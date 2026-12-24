# SPDX-License-Identifier: Apache-2.0
"""Promote approves what stage ran; rollback restores what its target ran.

Stage records the digests staging runs in the slot (`image-digests.json`)
and promote runs and approves exactly those, resolving nothing: a tag
that moved between the two changes nothing. Every switch records its
release's digests in the deploy state, and the history keeps them, so a
rollback restores its target's digests even when a tag shared across
releases has moved since.
"""
from __future__ import annotations

import json
from dataclasses import replace

import pytest
import yaml

from boxmunge.commands import deploy_images as di
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.project_registry import add_project
from boxmunge.release_target import DeployRefused, production_target
from boxmunge.staged_release import (
    SLOT_DIGESTS, STAGING_OVERLAY, SlotDigests, load_slot_digests, slot_dir,
    write_slot_digests,
)
from boxmunge.state import StateError, read_state
from boxmunge.supply_chain.ledger import Untracked, read_ledger
from boxmunge.supply_chain.release_digests import ReleaseDigests
from boxmunge.supply_chain.release_record import digests_doc, history_digests, parse_digests
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, staging_docker_off

P = "myapp"
NGINX = "docker.io/library/nginx"


def _d(n: int) -> str:
    return "sha256:" + f"{n:x}".rjust(64, "0")


def _rd(n: int) -> ReleaseDigests:
    return ReleaseDigests({"web": (NGINX, _d(n))}, {}, {"web": "nginx"}, {"web": _d(100 + n)})


class Registry:
    """What the shared `nginx` tag names now; the release step resolves to
    it, unless it is handed the digests a release recorded."""

    def __init__(self) -> None:
        self.tag = _d(1)
        self.calls: list[tuple[str, ReleaseDigests | None]] = []
        self.pulls: list[tuple[str, bool]] = []


@pytest.fixture
def registry(monkeypatch) -> Registry:
    reg = Registry()

    def prepare(paths, target, manifest, *, component, pull, render, rollback=False,
                refetch=frozenset(), recorded=None):
        reg.calls.append((component, recorded))
        reg.pulls.append((component, pull))
        digests = recorded if recorded is not None else ReleaseDigests(
            {"web": (NGINX, reg.tag)}, {}, {"web": "nginx"}, {"web": _d(99)})
        render(digests)
        return di.ReleasePrep({}, digests)
    monkeypatch.setattr(di, "prepare_release_users", prepare)
    return reg


def _bundles(paths) -> None:
    add_project(P, paths)
    for ts, version in ((V1, "v1"), (V2, "v2")):
        place_bundle(paths, timestamp=ts, files={"VERSION": f"{version}\n"})


def _overlay_image(paths) -> str:
    doc = yaml.safe_load(paths.project_compose_override(P).read_text())
    return doc["services"]["web"]["image"]


def _approved(paths):
    return read_ledger(paths, P).services["web"].approved


def test_promote_runs_exactly_the_staged_digests_even_if_prod_tag_moved(
        paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_stage(P, paths, ref=V2) == 0
        staged = load_slot_digests(slot_dir(paths, P)).digests
        assert staged.images == {"web": (NGINX, _d(2))}
        overlay = yaml.safe_load((slot_dir(paths, P) / STAGING_OVERLAY).read_text())
        assert overlay["services"]["web"]["image"] == f"{NGINX}@{_d(2)}"
        registry.tag = _d(3)  # the tag moved after the stage
        assert run_promote(P, paths) == 0
    assert registry.calls[-1] == ("promote", staged)
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(2), "promote")
    assert _overlay_image(paths) == f"{NGINX}@{_d(2)}"


def test_slot_without_digests_refuses_promote_naming_stage(paths, registry, capsys) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_stage(P, paths, ref=V2) == 0
        (slot_dir(paths, P) / SLOT_DIGESTS).unlink()
        assert run_promote(P, paths) == 1
    err = capsys.readouterr().err
    assert SLOT_DIGESTS in err and f"stage {P}" in err
    assert [c for c, _ in registry.calls] == ["deploy", "stage"]
    assert _approved(paths).digest == _d(1)
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"


def test_rollback_restores_the_digests_its_target_ran_after_the_shared_tag_moved(
        paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        registry.tag = _d(2)
        assert run_deploy(P, paths, ref=V2) == 0
        state = read_state(paths.project_deploy_state(P))
        assert history_digests(state, f"{P}-{V1}").images == {"web": (NGINX, _d(1))}
        assert history_digests(state, f"{P}-{V2}").images == {"web": (NGINX, _d(2))}
        assert run_rollback(P, paths, yes=True) == 0
    assert all(rec is not None and rec.images["web"] == (NGINX, _d(1))
               for comp, rec in registry.calls if comp == "rollback")
    approved = _approved(paths)
    assert (approved.digest, approved.how) == (_d(1), "deploy")
    assert _overlay_image(paths) == f"{NGINX}@{_d(1)}"


def test_rollback_to_a_release_with_no_recorded_digests_resolves_them_and_says_so(
        paths, registry, capsys) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_deploy(P, paths, ref=V2) == 0
        state_path = paths.project_deploy_state(P)
        state = read_state(state_path)
        del state["history"][0]["digests"]  # recorded before digests were
        state_path.write_text(json.dumps(state))
        assert run_rollback(P, paths, yes=True) == 0
    assert "no image digests were recorded" in capsys.readouterr().out
    assert all(rec is None for comp, rec in registry.calls if comp == "rollback")


def test_slot_digests_round_trip_and_a_corrupt_record_is_refused(tmp_path) -> None:
    rd = ReleaseDigests(
        {"web": (NGINX, _d(1))},
        {"app": {"python:3.13": ("docker.io/library/python", _d(2))}},
        {"web": "nginx"}, {"web": _d(3)},
        written=frozenset({("web", None), ("app", "python:3.13")}),
        untracked={"app": (Untracked("$BASE", "an ARG with no value"),)},
        unpinned=frozenset({("app", "python:3.13")}),
        local=frozenset({("app", "alpine")}))
    write_slot_digests(tmp_path, SlotDigests(rd, False))
    assert load_slot_digests(tmp_path) == SlotDigests(rd, False)
    assert parse_digests(json.loads(json.dumps(digests_doc(rd)))) == rd
    doc = json.loads((tmp_path / SLOT_DIGESTS).read_text())
    del doc["digests"]["images"]["web"]["image_id"]
    (tmp_path / SLOT_DIGESTS).write_text(json.dumps(doc))
    with pytest.raises(StateError, match="image_id"):
        load_slot_digests(tmp_path)
    (tmp_path / SLOT_DIGESTS).unlink()
    with pytest.raises(StateError, match="missing"):
        load_slot_digests(tmp_path)


def _project(paths) -> None:
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")


def test_build_and_pull_with_recorded_digests_resolves_nothing(paths, monkeypatch) -> None:
    """The recorded digests are rendered before the pull, so a missing
    image is fetched by its digest, never by its moved tag."""
    events: list = []
    from boxmunge.docker_containers import LocalImage
    monkeypatch.setattr(di.docker_containers, "local_image",
                        lambda ref: LocalImage(_d(102), (f"{NGINX}@{_d(2)}",)))
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: events.append(("run", cmd[-6:])))
    monkeypatch.setattr(di, "resolve_release_digests",
                        lambda *a, **k: pytest.fail("resolved again"))
    _project(paths)
    decided, digests = di.build_and_pull(
        production_target(paths, P), {"web": {"image": "nginx"}}, frozenset({"web"}),
        pull=True, ledger=read_ledger(paths, P), rerun="stage myapp",
        render=lambda rd: events.append(("render", rd)),
        recorded=di.Recorded(_rd(2), "the record", "stage again"))
    assert digests == _rd(2)
    assert decided == {"web": f"{NGINX}@{_d(2)}"}
    assert events == [("render", _rd(2)),
                      ("run", ["pull", "--ignore-buildable", "--policy", "missing", "--", "web"])]


def test_recorded_digests_that_do_not_cover_the_release_are_refused(paths, monkeypatch) -> None:
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: pytest.fail("pulled"))
    _project(paths)
    for services in ({"web": {"image": "nginx"}, "db": {"image": "pg"}},
                     {"web": {"image": "ghcr.io/example/nginx"}},
                     {"web": {"image": f"nginx@{_d(7)}"}}):
        with pytest.raises(DeployRefused, match="stage again"):
            di.build_and_pull(
                production_target(paths, P), services, pull=True,
                ledger=read_ledger(paths, P), rerun="stage myapp", render=lambda rd: None,
                recorded=di.Recorded(_rd(2), "the record", "stage again"))


def _gate_approves(paths, digest: str) -> None:
    """The nightly gate moved web to `digest` after its deploy."""
    from datetime import datetime, timezone
    from boxmunge.supply_chain.ledger import approve, update_ledger

    def change(ledger):
        entry = ledger.services["web"]
        return replace(ledger, services={**ledger.services, "web": approve(
            entry, digest, "cooldown", datetime.now(timezone.utc), _d(98))})
    update_ledger(paths, P, change)


def test_history_records_what_the_replaced_release_ran_when_it_was_replaced(
        paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        _gate_approves(paths, _d(4))
        registry.tag = _d(5)
        assert run_deploy(P, paths, ref=V2) == 0
        assert run_rollback(P, paths, yes=True) == 0
    rolled = [rec for comp, rec in registry.calls if comp == "rollback"]
    assert rolled and all(rec.images["web"] == (NGINX, _d(4)) for rec in rolled)
    assert _approved(paths).digest == _d(4)
    assert _overlay_image(paths) == f"{NGINX}@{_d(4)}"


def test_a_no_pull_stage_is_promoted_without_pull(paths, registry) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        assert run_stage(P, paths, ref=V2, pull=False) == 0
        assert load_slot_digests(slot_dir(paths, P)).pull is False
        assert run_promote(P, paths) == 0
    assert registry.pulls[-1] == ("promote", False)


def test_a_git_rollback_runs_its_targets_recorded_digests(paths, registry, tmp_path) -> None:
    from tests.git_helpers import commit
    from tests.git_project_helpers import git_project
    _pdir, work = git_project(paths, tmp_path)
    registry.tag = _d(2)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=commit(work, {"VERSION": "B\n"}, "B")) == 0
        assert run_rollback(P, paths, yes=True) == 0
    rolled = [rec for comp, rec in registry.calls if comp == "rollback"]
    assert rolled and all(rec.images["web"] == (NGINX, _d(1)) for rec in rolled)
    assert _approved(paths).digest == _d(1)


_BASE = "docker.io/library/python"


def _built(pinned_digest: int) -> ReleaseDigests:
    return ReleaseDigests({}, {"app": {"python:3.13": (_BASE, _d(pinned_digest))}}, {}, {})


@pytest.mark.parametrize("store, from_store", [((f"python@{_d(5)}",), True),
                                                ((f"python@{_d(6)}",), False),
                                                (None, False)])
def test_a_build_without_pull_builds_a_recorded_base_the_store_holds_from_it(
        paths, monkeypatch, capsys, store, from_store) -> None:
    from boxmunge.docker_containers import LocalImage
    monkeypatch.setattr(di.docker_containers, "local_image",
                        lambda ref: None if store is None else LocalImage(_d(9), store))
    built: list = []
    monkeypatch.setattr(di, "build_services",
                        lambda paths, target, builds, *, pull, unpinned: built.append((pull, unpinned)))
    rendered: list[ReleaseDigests] = []
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text("services:\n  app:\n    build: .\n")
    _decided, digests = di.build_and_pull(
        production_target(paths, P), {"app": {"build": "."}}, pull=False,
        ledger=read_ledger(paths, P), rerun="x", render=rendered.append,
        recorded=di.Recorded(_built(5), "the record", "deploy again"))
    assert digests == _built(5)  # what is recorded and approved is unchanged
    bases = rendered[0].overlay()["bases"]
    assert bases == ({} if from_store else {"app": {"python:3.13": f"{_BASE}@{_d(5)}"}})
    assert built == [(False, frozenset())]
    out = capsys.readouterr().out
    assert ("built from this box's image store" in out) is from_store
    assert ("fetches it by that digest" in out) is not from_store


def test_a_pulling_build_keeps_recorded_bases_pinned(paths, monkeypatch) -> None:
    monkeypatch.setattr(di.docker_containers, "local_image",
                        lambda ref: pytest.fail("the store is not asked"))
    monkeypatch.setattr(di, "build_services", lambda *a, **k: None)
    rendered: list[ReleaseDigests] = []
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text("services:\n  app:\n    build: .\n")
    di.build_and_pull(production_target(paths, P), {"app": {"build": "."}}, pull=True,
                      ledger=read_ledger(paths, P), rerun="x", render=rendered.append,
                      recorded=di.Recorded(_built(5), "the record", "deploy again"))
    assert rendered[0].overlay()["bases"] == {"app": {"python:3.13": f"{_BASE}@{_d(5)}"}}


def test_a_rollback_records_refusal_names_its_history_entry_and_no_rollback(paths) -> None:
    target = production_target(paths, P)
    recorded = di._recorded(paths, target, "rollback", _rd(1))
    assert str(paths.project_deploy_state(P)) in recorded.where
    assert "known-good bundle, then `prod-deploy myapp`" in recorded.instead
    assert "rollback" not in recorded.instead
    assert "stage myapp" in di._recorded(paths, target, "promote", _rd(1)).instead


@pytest.mark.decides_users
def test_users_are_decided_from_the_recorded_image_not_the_tag(paths, monkeypatch) -> None:
    """prepare_release_users on a record: image_facts reads repo@digest."""
    from boxmunge.docker_containers import ImageFacts, LocalImage
    monkeypatch.setattr(di, "_run", lambda cmd, **kw: None)
    monkeypatch.setattr(di.docker_containers, "local_image",
                        lambda ref: LocalImage(_d(9), (f"{NGINX}@{_d(2)}",)))
    read: list[str] = []
    monkeypatch.setattr(di, "image_facts",
                        lambda ref: read.append(ref) or ImageFacts(_d(9), "", ()))
    monkeypatch.setattr(di, "decide_users", lambda *a: ({}, []))
    monkeypatch.setattr(di, "remap_offset", lambda p: 0)
    monkeypatch.setattr(di.deploy_checks, "release_problems", lambda *a, **k: ([], []))
    _project(paths)
    di.prepare_release_users(paths, production_target(paths, P), {"project": P},
                             component="promote", pull=True, render=lambda rd: None,
                             recorded=_rd(2))
    assert read == [f"{NGINX}@{_d(2)}"]


def test_the_rollback_restore_runs_the_targets_recorded_digests(paths, monkeypatch) -> None:
    from boxmunge.commands import rollback
    from boxmunge.commands.release_config import ReleaseDecision
    seen: list = []
    monkeypatch.setattr(rollback, "decide_release_users",
                        lambda *a, recorded, **k: seen.append(recorded)
                        or ReleaseDecision({}, recorded))
    monkeypatch.setattr(rollback, "promote_candidates", lambda *a: None)
    monkeypatch.setattr(rollback, "prepare_compose_override", lambda *a, **k: None)
    monkeypatch.setattr(rollback, "check_start", lambda *a, **k: None)
    monkeypatch.setattr(rollback, "_restore_data", lambda *a: True)

    class Txn:
        id = "t1"
    assert rollback.restore_rolled_back_data(P, paths, {}, "snap", Txn(), _rd(1)) == _rd(1)
    assert seen == [_rd(1)]


def test_promote_keeps_a_held_back_user_change_it_did_not_pull_again(paths, monkeypatch) -> None:
    from boxmunge import user_drift
    from boxmunge.commands import release_config
    from boxmunge.docker_containers import LocalImage
    pdir = paths.project_dir(P)
    pdir.mkdir(parents=True)
    (pdir / "compose.yml").write_text(
        "services:\n  web:\n    image: nginx\n  db:\n    image: postgres\n")
    drift = paths.project_user_drift(P)
    drift.parent.mkdir(parents=True, exist_ok=True)
    drift.write_text(json.dumps({"services": ["db", "gone", "web"]}))
    candidate = di.candidate_name(P, "db")
    monkeypatch.setattr(release_config.docker_containers, "local_image",
                        lambda ref: LocalImage(_d(9), ()) if ref == candidate else None)
    monkeypatch.setattr(release_config, "_run", lambda cmd, **kw: None)
    release_config.promote_candidates(paths, P)
    assert user_drift.held_back(paths, P) == {"web"}


def _unapprove(paths) -> None:
    """web's ledger entry approves nothing (approved: null)."""
    from boxmunge.supply_chain.ledger import update_ledger

    def change(ledger):
        entry = ledger.services["web"]
        return replace(ledger, services={**ledger.services, "web": replace(entry, approved=None)})
    update_ledger(paths, P, change)


@pytest.mark.parametrize("break_ledger", [lambda p: p.supply_chain_ledger(P).unlink(),
                                          _unapprove], ids=["removed", "approved-null"])
def test_a_ledger_that_does_not_approve_the_replaced_release_never_fails_the_switch(
        paths, registry, capsys, break_ledger) -> None:
    from tests.stage_helpers import V3
    _bundles(paths)
    place_bundle(paths, timestamp=V3, files={"VERSION": "v3\n"})
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        break_ledger(paths)
        registry.tag = _d(2)
        assert run_deploy(P, paths, ref=V2) == 0
        state = read_state(paths.project_deploy_state(P))
        assert state["current_ref"] == f"{P}-{V2}"
        assert "WARNING" in capsys.readouterr().out
        # The entry keeps the digest V1 was switched to.
        assert history_digests(state, f"{P}-{V1}").images == {"web": (NGINX, _d(1))}
        registry.tag = _d(3)
        assert run_deploy(P, paths, ref=V3) == 0
    assert read_state(paths.project_deploy_state(P))["current_ref"] == f"{P}-{V3}"
    assert _approved(paths).digest == _d(3)


def test_an_unreadable_switch_time_record_is_recorded_as_none(paths, registry, capsys) -> None:
    _bundles(paths)
    with staging_docker_off():
        assert run_deploy(P, paths, ref=V1) == 0
        state_path = paths.project_deploy_state(P)
        state = read_state(state_path)
        state["digests"] = {"version": 1}
        state_path.write_text(json.dumps(state))
        assert run_deploy(P, paths, ref=V2) == 0
    state = read_state(paths.project_deploy_state(P))
    assert state["current_ref"] == f"{P}-{V2}" and state["history"][0]["digests"] is None
    assert "cannot be read" in capsys.readouterr().out
