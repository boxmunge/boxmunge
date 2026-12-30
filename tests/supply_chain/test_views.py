# SPDX-License-Identifier: Apache-2.0
"""The supply-chain views over a box: targets, rows and the stable JSON."""
from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from boxmunge.api.actions.supply_chain_views import SERVICE_TIER, SUMMARY, TARGET
from boxmunge.api.dev.fixture import make_fixture
from boxmunge.api.schema import validate
from boxmunge.commands.supply_chain_cmd import run_view
from boxmunge.config import ConfigError
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, update_ledger
from boxmunge.supply_chain.refs import frontend_key
from boxmunge.supply_chain.views import (
    FleetDrift, caddy_rows, fleet_view, load_supply_chain_config, project_view,
)
from boxmunge.supply_chain.views_text import (
    format_text, status_cell, target_lines, tier_line,
)
from tests.autofix_helpers import patch_record, write_patches

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
A, B = ("sha256:" + c * 64 for c in "ab")


def _entry(ref="postgres:16-alpine", how="deploy", approved=A, seen=(), last_failed=None):
    return Entry(ref=ref, repository="docker.io/library/postgres",
                 approved=Approval(approved, how, NOW - timedelta(days=1)) if approved else None,
                 image_id=None, seen=(Seen(A, NOW - timedelta(days=1), NOW - timedelta(days=1)), *seen),
                 last_failed=last_failed, verified=None)


@pytest.fixture
def box(tmp_path):
    return make_fixture(tmp_path / "box", now=NOW)


def _ledger(paths, target, services=None, bases=None):
    update_ledger(paths, target,
                  lambda _: Ledger(target, services or {}, bases or {}))


def _corrupt(path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")


def test_caddy_row_present(box) -> None:
    """Caddy is a target even before its ledger exists: not yet identified."""
    rows = caddy_rows(box, NOW, load_supply_chain_config(box), FleetDrift())
    assert [(r.target, r.tier.service, r.tier.tier.value) for r in rows] == [
        ("caddy", "caddy", "untrusted")]
    _ledger(box, "caddy", {"caddy": _entry(ref="caddy:2-alpine")})
    view = fleet_view(box, NOW)
    assert view["targets"][0]["target"] == "caddy"
    assert view["targets"][0]["services"][0]["tier"] == "cooldown"


def test_a_corrupt_caddy_ledger_is_unreadable_like_a_project(box) -> None:
    _corrupt(box.supply_chain_ledger("caddy"))
    view = fleet_view(box, NOW)
    assert [u["target"] for u in view["unreadable"]] == ["caddy"]
    assert "billing" in [t["target"] for t in view["targets"]]


def test_fleet_json_schema_stable(box) -> None:
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),))},
            {"worker": {"python:3.13-alpine": replace(_entry(ref="python:3.13-alpine"))}})
    view = fleet_view(box, NOW)
    assert validate(SUMMARY, view) == []
    assert set(view) == {"targets", "counts", "unreadable"}
    assert [t["target"] for t in view["targets"]] == ["caddy", "billing", "blog", "shop",
                                                      "wiki"]
    shop = next(t for t in view["targets"] if t["target"] == "shop")
    web, worker = shop["services"]
    assert set(web) == set(SERVICE_TIER["properties"])
    assert web == {
        "service": "web", "declared": True, "ref": "postgres:16-alpine", "tier": "cooldown",
        "why": web["why"], "soak": "soaking", "clears_at": "2026-12-03T09:00:00Z",
        "floating_tag": False, "approved_digest": A, "approved_how": "deploy",
        "last_failed": None, "base_tiers": []}
    assert worker["tier"] == "built" and worker["base_tiers"] == [
        {"ref": "python:3.13-alpine", "tier": "cooldown", "why": None}]
    assert view["counts"] == {"verified": 0, "pinned": 0, "cooldown": 1, "built": 1,
                              "untrusted": 5,
                              "bases": {"verified": 0, "pinned": 0, "cooldown": 1, "built": 0,
                                        "untrusted": 0}}
    assert json.loads(json.dumps(view)) == view


def test_a_broken_host_config_degrades_the_fleet_view(box) -> None:
    box.config_file.write_text("[")
    view = fleet_view(box, NOW)
    assert validate(SUMMARY, view) == []
    assert (view["targets"], view["counts"]) == ([], None)
    assert [u["target"] for u in view["unreadable"]] == [None]
    with pytest.raises(ConfigError):
        project_view(box, "shop", NOW)


def test_a_pinned_service_is_pinned(box) -> None:
    from boxmunge.supply_chain.decisions import Decision, add_decision
    _ledger(box, "shop", {"web": _entry()})
    add_decision(box, "shop", Decision(
        id="01JD0000000000000000000000", kind="pin", project="shop", service="web",
        repository=None, digest=A, identity=None, reason="hold", attestation=None,
        actor="operator", created_at=NOW))
    web = project_view(box, "shop", NOW)["services"][0]
    assert (web["service"], web["tier"]) == ("web", "pinned")


def test_project_updates_off_and_cooldown_zero(box) -> None:
    _ledger(box, "shop", {"web": _entry()})
    manifest_path = box.project_manifest("shop")
    manifest = yaml.safe_load(manifest_path.read_text())
    manifest["security"]["cooldown_hours"] = 0
    manifest_path.write_text(yaml.safe_dump(manifest))
    # A project cannot lower the host's cooldown (SHELL-03): still cooldown.
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "cooldown"
    box.config_file.write_text(box.config_file.read_text() + "security: {cooldown_hours: 0}\n")
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "untrusted"
    manifest["container_updates"] = {"enabled": False}
    manifest_path.write_text(yaml.safe_dump(manifest))
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "pinned"


def test_a_corrupt_ledger_is_unreadable_not_hidden(box) -> None:
    path = box.supply_chain_ledger("shop")
    _corrupt(path)
    view = fleet_view(box, NOW)
    assert [u["target"] for u in view["unreadable"]] == ["shop"]
    assert str(path) in view["unreadable"][0]["error"]
    with pytest.raises(StateError):
        project_view(box, "shop", NOW)


def test_a_patched_service_without_a_ledger_entry_has_an_untrusted_base(box) -> None:
    write_patches(box, "shop", patch_record("shop", "web"))
    view = project_view(box, "shop", NOW)
    web = view["services"][0]
    assert web["tier"] == "built" and web["base_tiers"] == [
        {"ref": "nginx:1.27", "tier": "untrusted", "why": None}]
    from boxmunge.supply_chain.views import tier_counts
    counts = tier_counts([view])
    assert counts["built"] == 1 and counts["bases"]["untrusted"] == 1
    assert tier_line(counts) == "1 built (1 untrusted base), 1 untrusted"
    assert status_cell(counts) == "1/2 untrusted, 1 untrusted base"


def test_a_service_only_in_the_ledger_is_marked_and_not_counted(box) -> None:
    _ledger(box, "shop", {"old": _entry()})
    from boxmunge.supply_chain.views import tier_counts
    view = project_view(box, "shop", NOW)
    old = next(s for s in view["services"] if s["service"] == "old")
    assert old["declared"] is False
    assert tier_counts([view])["cooldown"] == 0
    assert "no longer declared" in "\n".join(target_lines(view))


def test_last_failed_is_surfaced(box) -> None:
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),),
                                        last_failed=B)})
    web = project_view(box, "shop", NOW)["services"][0]
    assert web["last_failed"] == B
    text = " ".join(" ".join(target_lines({"services": [web]})).split())
    assert f"{B[:19]} failed to apply; see container-update" in text


def test_text_fits_80_columns(box) -> None:
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),))})
    text = format_text(fleet_view(box, NOW)["targets"])
    lines = text.splitlines()
    assert lines[0].split() == ["TARGET/SERVICE", "TIER", "APPROVED"]
    assert max(len(line) for line in lines) <= 80
    at = next(i for i, line in enumerate(lines) if line.startswith("shop/web "))
    assert lines[at].split() == ["shop/web", "cooldown", A[:19]]
    assert "soaking until 2026-12-03 09:00 UTC" in " ".join(" ".join(lines[at + 1:at + 4]).split())


def test_security_block_lines(box) -> None:
    _ledger(box, "shop", {"web": _entry()})
    lines = target_lines(project_view(box, "shop", NOW))
    assert lines[0].split() == ["web:", "cooldown", A[:19]]
    worker = next(i for i, line in enumerate(lines) if "worker:" in line)
    assert lines[worker].split() == ["worker:", "untrusted", "-"]
    assert "not yet identified" in lines[worker + 1]


def test_cli_json_is_the_action_result(box, capsys) -> None:
    assert run_view(box, "shop", True) == 0
    assert validate(TARGET, json.loads(capsys.readouterr().out)) == []
    assert run_view(box, "newapp", False) == 1
    assert "not deployed" in capsys.readouterr().err


def test_tier_line() -> None:
    zero = {"verified": 0, "pinned": 0, "cooldown": 0, "built": 0, "untrusted": 0}
    assert tier_line({**zero, "cooldown": 2, "built": 1, "bases": zero}) == "2 cooldown, 1 built"
    assert status_cell({**zero, "cooldown": 2, "bases": zero}) == "2 protected"


def test_a_cooldown_over_the_limit_is_named_by_its_file(box) -> None:
    box.config_file.write_text(box.config_file.read_text() + "security: {cooldown_hours: 99}\n")
    [fault] = fleet_view(box, NOW)["unreadable"]
    assert "cooldown_hours" in fault["error"] and "above 72" in fault["error"]


def test_a_compose_only_service_is_declared_and_counted(box) -> None:
    """compose-only services are supported: an unidentified db there is an
    untrusted image running, and is counted."""
    compose = box.project_compose("shop")
    doc = yaml.safe_load(compose.read_text())
    doc["services"]["db"] = {"image": "postgres:16"}
    compose.write_text(yaml.safe_dump(doc))
    _ledger(box, "shop", {"db": _entry(ref="postgres:16", approved=None)})
    from boxmunge.supply_chain.views import tier_counts
    view = project_view(box, "shop", NOW)
    db = next(s for s in view["services"] if s["service"] == "db")
    assert db["declared"] is True and db["tier"] == "untrusted"
    counts = tier_counts([view])
    assert counts["untrusted"] == 3
    assert status_cell(counts) == "3/3 untrusted"


def test_a_missing_compose_file_is_a_supply_chain_fault(box) -> None:
    box.project_compose("shop").unlink()
    with pytest.raises(StateError, match="compose.yml"):
        project_view(box, "shop", NOW)


def test_an_untracked_base_is_an_untrusted_base_not_tracked(box) -> None:
    from boxmunge.supply_chain.ledger import Untracked
    from boxmunge.supply_chain.views_text import detail_text
    kept = _entry(ref="python:3.13-alpine")
    update_ledger(box, "shop", lambda _: Ledger(
        "shop", {}, {"worker": {"python:3.13-alpine": kept}},
        {"worker": (Untracked("python:3.13-alpine", "the build takes it from the store"),
                    Untracked("${BASE}", "the build ARG BASE has no value here"))}))
    view = project_view(box, "shop", NOW)
    assert validate(SUMMARY, {"targets": [view], "counts": None, "unreadable": []}) == []
    worker = next(s for s in view["services"] if s["service"] == "worker")
    assert worker["tier"] == "built" and worker["base_tiers"] == [
        {"ref": "python:3.13-alpine", "tier": "untrusted",
         "why": "base not tracked: the build takes it from the store"},
        {"ref": "${BASE}", "tier": "untrusted",
         "why": "base not tracked: the build ARG BASE has no value here"}]
    assert "base not tracked: the build ARG BASE" in detail_text(worker)


def _drift_store(fake_containers, image) -> None:
    """The local image store has the approved digest A of postgres as `image`."""
    from boxmunge.docker_containers import LocalImage
    fake_containers.images[f"docker.io/library/postgres@{A}"] = LocalImage(image, ())


def test_digest_drift_makes_the_service_untrusted(box, fake_containers) -> None:
    approved_id, other_id = ("sha256:" + c * 64 for c in "cd")
    _ledger(box, "shop", {"web": _entry()})
    _drift_store(fake_containers, approved_id)
    fake_containers.run("shop", "web", approved_id)
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "cooldown"
    # A stopped container counts: its restart policy starts it on its own image.
    fake_containers.run("shop", "web", other_id, running=False)
    web = project_view(box, "shop", NOW)["services"][0]
    assert (web["tier"], web["why"]) == (
        "untrusted", "digest drift: a container of this service (running or stopped) is on "
                     "another image than the approved digest")


def test_caddy_drift_is_shown(box, fake_containers) -> None:
    _ledger(box, "caddy", {"caddy": _entry(ref="caddy:2-alpine")})
    fake_containers.run("caddy", "caddy", "sha256:" + "e" * 64)
    (caddy,) = fleet_view(box, NOW)["targets"][0]["services"]
    assert caddy["tier"] == "untrusted" and caddy["why"].startswith("digest drift")


def test_a_drift_read_failure_is_a_supply_chain_fault_only(box, monkeypatch) -> None:
    from boxmunge.commands.status import collect_status
    from boxmunge.docker_run import DockerError
    _ledger(box, "caddy", {"caddy": _entry(ref="caddy:2-alpine")})
    _ledger(box, "shop", {"web": _entry()})
    before = next(r for r in collect_status(box).rows if r["project"] == "shop")
    reads = []

    def down():
        reads.append(1)
        raise DockerError("Cannot connect to the Docker daemon")
    monkeypatch.setattr("boxmunge.docker_containers.fleet_containers", down)
    view = fleet_view(box, NOW)
    assert reads == [1], "a failed read is not retried per target"
    assert {u["target"] for u in view["unreadable"]} == {"caddy", "shop"}
    assert "cannot check shop for digest drift" in next(
        u["error"] for u in view["unreadable"] if u["target"] == "shop")
    with pytest.raises(StateError, match="Docker daemon"):
        project_view(box, "shop", NOW)
    row = next(r for r in collect_status(box).rows if r["project"] == "shop")
    assert row["supply_chain"] is None and "digest drift" in row["supply_chain_error"]
    assert before["supply_chain_error"] is None
    unchanged = ("state", "last_check", "deployed_at", "quarantine", "patched", "autofixing",
                 "error")
    assert {k: row[k] for k in unchanged} == {k: before[k] for k in unchanged}
    assert row["state"] == before["state"] != "error"


def test_a_running_service_with_no_ledger_entry_is_not_yet_identified(
        box, fake_containers) -> None:
    fake_containers.run("shop", "web", "sha256:" + "f" * 64)
    web = next(s for s in project_view(box, "shop", NOW)["services"] if s["service"] == "web")
    assert (web["tier"], web["approved_digest"]) == ("untrusted", None)
    assert web["why"].startswith("not yet identified")


def _compose(box, services) -> None:
    box.project_compose("shop").write_text(yaml.safe_dump({"services": services}))


def test_a_build_only_project_with_no_ledger_is_built(box) -> None:
    """A box upgraded in place has no ledger for a build-only project until
    its next deploy: its build services are still built, never untrusted."""
    _compose(box, {"web": {"build": "."}, "worker": {"build": {"context": "w"}}})
    from boxmunge.supply_chain.views import tier_counts
    view = project_view(box, "shop", NOW)
    assert [(s["service"], s["tier"], s["base_tiers"]) for s in view["services"]] == [
        ("web", "built", []), ("worker", "built", [])]
    assert all("its bases are recorded at its next deploy" in s["why"]
               for s in view["services"])
    assert status_cell(tier_counts([view])) == "2 protected"


def test_a_mixed_project_with_no_ledger(box) -> None:
    _compose(box, {"web": {"image": "nginx:1.27"},
                   "worker": {"image": "registry.example.test/w:1", "build": "."}})
    web, worker = project_view(box, "shop", NOW)["services"]
    assert (web["service"], web["tier"]) == ("web", "untrusted")
    assert web["why"].startswith("not yet identified")
    assert (worker["service"], worker["tier"]) == ("worker", "built")


def test_a_service_extending_a_build_service_is_built(box) -> None:
    _compose(box, {"web": {"image": "nginx:1.27"},
                   "worker": {"extends": {"service": "base"}},
                   "base": {"build": "."}})
    tiers = {s["service"]: s["tier"] for s in project_view(box, "shop", NOW)["services"]}
    assert tiers == {"base": "built", "web": "untrusted", "worker": "built"}


def test_a_recorded_build_names_no_missing_bases(box) -> None:
    _compose(box, {"web": {"build": "."}, "worker": {"build": "."}})
    _ledger(box, "shop", bases={"worker": {"python:3.13-alpine": _entry(
        ref="python:3.13-alpine")}})
    worker = next(s for s in project_view(box, "shop", NOW)["services"]
                  if s["service"] == "worker")
    assert worker["why"] == "built on this box from its Dockerfile"


def test_a_build_with_a_syntax_line_is_readable_and_shows_its_frontend(box) -> None:
    _compose(box, {"web": {"build": "."}})
    key = frontend_key("docker/dockerfile:1")
    _ledger(box, "shop", bases={"web": {key: _entry(ref=key)}})
    view = fleet_view(box, NOW)
    assert "shop" not in [u["target"] for u in view["unreadable"]]
    (shop,) = [t for t in view["targets"] if t["target"] == "shop"]
    web = next(s for s in shop["services"] if s["service"] == "web")
    assert (web["tier"], web["floating_tag"]) == ("built", False)
    assert web["base_tiers"] == [{"ref": key, "tier": "cooldown", "why": None}]


def test_compose_build_never_hides_a_recorded_registry_service(box) -> None:
    """The compose files are deploy-writable: a `build:` added on disk to a
    service the ledger records as a registry image does not make the view
    show it built (and drop its cooldown and drift) before a deploy."""
    _compose(box, {"web": {"image": "postgres:16-alpine", "build": "."},
                   "worker": {"build": "."}})
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),))})
    web, worker = project_view(box, "shop", NOW)["services"]
    assert (web["service"], web["tier"], web["soak"]) == ("web", "cooldown", "soaking")
    assert (worker["service"], worker["tier"]) == ("worker", "built")
