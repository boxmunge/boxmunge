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
from boxmunge.state import StateError
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, update_ledger
from boxmunge.supply_chain.views import (
    caddy_rows, fleet_view, format_text, project_view, tier_line,
)

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
A, B = ("sha256:" + c * 64 for c in "ab")


def _entry(ref="postgres:16-alpine", how="deploy", approved=A, seen=()):
    return Entry(ref=ref, repository="docker.io/library/postgres",
                 approved=Approval(approved, how, NOW - timedelta(days=1)) if approved else None,
                 image_id=None, seen=(Seen(A, NOW - timedelta(days=1)), *seen),
                 last_failed=None, verified=None)


@pytest.fixture
def box(tmp_path):
    return make_fixture(tmp_path / "box", now=NOW)


def _ledger(paths, target, services=None, bases=None):
    update_ledger(paths, target,
                  lambda _: Ledger(target, services or {}, bases or {}))


def test_caddy_row_present(box) -> None:
    """Caddy is a target even before its ledger exists: not yet identified."""
    rows = caddy_rows(box, NOW)
    assert [(r.target, r.tier.service, r.tier.tier.value) for r in rows] == [
        ("caddy", "caddy", "untrusted")]
    _ledger(box, "caddy", {"caddy": _entry(ref="caddy:2-alpine")})
    view = fleet_view(box, NOW)
    assert view["targets"][0]["target"] == "caddy"
    assert view["targets"][0]["services"][0]["tier"] == "cooldown"


def test_fleet_json_schema_stable(box) -> None:
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2)),))},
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
        "service": "web", "ref": "postgres:16-alpine", "tier": "cooldown",
        "why": web["why"], "soak": "soaking", "clears_at": "2026-12-03T09:00:00Z",
        "floating_tag": False, "approved_digest": A, "approved_how": "deploy",
        "base_tiers": []}
    assert worker["tier"] == "built" and worker["base_tiers"] == [
        {"ref": "python:3.13-alpine", "tier": "cooldown"}]
    assert view["counts"] == {"verified": 0, "pinned": 0, "cooldown": 1, "built": 1,
                              "untrusted": 5}
    assert json.loads(json.dumps(view)) == view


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
    manifest["container_updates"] = {"enabled": False}
    manifest_path.write_text(yaml.safe_dump(manifest))
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "pinned"
    manifest["security"]["cooldown_hours"] = 0
    manifest_path.write_text(yaml.safe_dump(manifest))
    assert project_view(box, "shop", NOW)["services"][0]["tier"] == "untrusted"


def test_a_corrupt_ledger_is_unreadable_not_hidden(box) -> None:
    path = box.supply_chain_ledger("shop")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{")
    view = fleet_view(box, NOW)
    assert [u["target"] for u in view["unreadable"]] == ["shop"]
    assert str(path) in view["unreadable"][0]["error"]
    with pytest.raises(StateError):
        project_view(box, "shop", NOW)


def test_text_is_one_row_per_service(box) -> None:
    _ledger(box, "shop", {"web": _entry(seen=(Seen(B, NOW - timedelta(hours=2)),))})
    text = format_text([project_view(box, "shop", NOW)], NOW)
    lines = text.splitlines()
    assert lines[0].split()[:5] == ["TARGET", "SERVICE", "TIER", "APPROVED", "SOAK"]
    web = next(line for line in lines if " web " in line)
    assert "cooldown" in web and A[:19] in web and A[:20] not in web
    assert "soaking until 2026-12-03 09:00 UTC" in web
    assert len(lines) == 3


def test_cli_json_is_the_action_result(box, capsys) -> None:
    assert run_view(box, "shop", True) == 0
    assert validate(TARGET, json.loads(capsys.readouterr().out)) == []
    assert run_view(box, "newapp", False) == 1
    assert "not deployed" in capsys.readouterr().err


def test_tier_line() -> None:
    assert tier_line({"verified": 0, "pinned": 0, "cooldown": 2, "built": 1,
                      "untrusted": 0}) == "2 cooldown, 1 built"


def test_security_block_lines(box) -> None:
    from boxmunge.supply_chain.views import target_lines
    _ledger(box, "shop", {"web": _entry()})
    lines = target_lines(project_view(box, "shop", NOW), NOW)
    assert lines[0].split() == ["web:", "cooldown", A[:19]]
    assert "not yet identified" in lines[3] and lines[2].split() == ["worker:", "untrusted", "-"]
