"""A deployed project whose manifest vanished stays visible and fails the fleet."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

from boxmunge.backup_evidence import deployed_projects
from boxmunge.commands.check_all import run_check_all
from boxmunge.health_checks.backup_freshness import check_backup_freshness
from boxmunge.health_checks.projects import check_project_containers
from boxmunge.health_checks.security import check_cve_scan_freshness
from boxmunge.project_inventory import Inventory, classify
from boxmunge.project_registry import add_project, deployed_among, read_registry
from tests.backup_alert_helpers import backed_up_project

DAMAGED, HEALTHY, WAITING = "alpha", "omega", "pending-one"


def _deployed(paths, name):
    pdir = backed_up_project(paths, name)
    paths.project_deploy_state(name).parent.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state(name).write_text(json.dumps(
        {"current_ref": "v1", "deployed_at": "2026-11-01T00:00:00+00:00"}))
    add_project(name, paths)
    return pdir


@pytest.fixture
def fleet(paths):
    bad = _deployed(paths, DAMAGED)
    _deployed(paths, HEALTHY)
    paths.project_dir(WAITING).mkdir(parents=True)
    add_project(WAITING, paths)
    return bad


def test_classification(paths, fleet) -> None:
    assert classify(WAITING, paths) is Inventory.AWAITING
    assert classify(HEALTHY, paths) is Inventory.DEPLOYED
    (fleet / "manifest.yml").unlink()
    assert classify(DAMAGED, paths) is Inventory.DAMAGED


def test_a_dangling_manifest_link_is_still_deployed(paths, fleet) -> None:
    (fleet / "manifest.yml").unlink()
    os.symlink("repo/manifest.yml", fleet / "manifest.yml")
    assert classify(DAMAGED, paths) is Inventory.DEPLOYED


@pytest.mark.parametrize("damage", ["deleted", "dangling"])
def test_discovery_keeps_the_damaged_project_and_skips_the_waiting_one(
        paths, fleet, damage) -> None:
    (fleet / "manifest.yml").unlink()
    if damage == "dangling":
        os.symlink("repo/manifest.yml", fleet / "manifest.yml")
    names = read_registry(paths).names
    assert deployed_among(names, paths) == [DAMAGED, HEALTHY]
    assert deployed_projects(paths) == [DAMAGED, HEALTHY]


def test_health_checks_warn_about_the_damaged_project(paths, fleet, monkeypatch) -> None:
    (fleet / "manifest.yml").unlink()
    monkeypatch.setattr("boxmunge.health_checks.projects.compose_inventory.running_inventory",
                        lambda **k: type("R", (), {"is_running": lambda s, n: True})())
    now = datetime.now(timezone.utc)
    for check in (check_backup_freshness(paths, now=now), check_cve_scan_freshness(paths, now=now),
                  check_project_containers(paths)):
        assert check.status == "warn" and DAMAGED in check.detail, check
        assert WAITING not in check.detail


def test_check_all_visits_the_later_project_and_fails(paths, fleet, monkeypatch, capsys) -> None:
    (fleet / "manifest.yml").unlink()
    visited = []
    # The damaged project goes through the real per-project boundary.
    from boxmunge.commands import check_all
    real = check_all._check_one
    monkeypatch.setattr("boxmunge.commands.check_all._check_project",
                        lambda name, p, ro, tick: (visited.append(name), real(name, p, ro, tick))[1]
                        if name == DAMAGED else visited.append(name) or 0)
    assert run_check_all(paths, read_only=True) == 1
    assert visited == [DAMAGED, HEALTHY]
    assert DAMAGED in capsys.readouterr().err


def test_backup_all_reports_the_damaged_project_and_still_backs_up_the_rest(
        paths, fleet, monkeypatch) -> None:
    from boxmunge.commands import backup_cmd
    (fleet / "manifest.yml").unlink()
    seen = []
    real = backup_cmd._attempt_isolated
    monkeypatch.setattr(backup_cmd, "_attempt_isolated",
                        lambda name, p, signer: seen.append(name) or real(name, p, signer)
                        if name == DAMAGED else seen.append(name) or backup_cmd.BackupAttemptResult.OK)
    monkeypatch.setattr(backup_cmd, "notify", lambda *a, **k: True)
    assert backup_cmd.run_backup_all(paths) == 1
    assert seen == [DAMAGED, HEALTHY]


def test_status_shows_the_damaged_project_as_an_error_not_pre_registered(paths, fleet) -> None:
    from boxmunge.commands.status import collect_status
    (fleet / "manifest.yml").unlink()
    snap = collect_status(paths)
    rows = {r["project"]: r for r in snap.rows}
    assert rows[DAMAGED]["state"] != "pre_registered"
    assert rows[WAITING]["state"] == "pre_registered"
    assert any(n == DAMAGED for n, _ in snap.failures)


def test_the_security_profiles_check_reports_the_damaged_project(paths, fleet) -> None:
    from boxmunge.health_checks.security import check_security_profiles
    (fleet / "manifest.yml").unlink()
    check = check_security_profiles(paths)
    assert check.status == "warn" and DAMAGED in check.detail and WAITING not in check.detail


def test_container_update_targets_report_not_skip_the_damaged_project(paths, fleet) -> None:
    from boxmunge.container_update_targets import build_targets
    (fleet / "manifest.yml").unlink()
    names = [t.name for t in build_targets(paths, {"security": {"cooldown_hours": 24}})]
    assert HEALTHY in names and DAMAGED not in names
    assert f"{DAMAGED}" in paths.log_file.read_text()


def test_cve_suppress_targets_leave_out_the_damaged_project_loudly(paths, fleet) -> None:
    from boxmunge.commands.security_suppress_targets import all_currently_quarantining_cves
    (fleet / "manifest.yml").unlink()
    _, left_out = all_currently_quarantining_cves(paths)
    assert left_out == [DAMAGED]


def test_the_console_shows_the_damaged_project_marked_damaged(paths, fleet) -> None:
    from boxmunge.tui.data import load_all_project_status
    (fleet / "manifest.yml").unlink()
    rows = {r.name: r for r in load_all_project_status(paths)}
    assert rows[DAMAGED].status == "damaged" and WAITING not in rows


def _staged_only(paths, name, state="ready"):
    """What a stage of a never-deployed bundle project leaves: the staging
    slot and a deploy record holding only the project's ID."""
    from dataclasses import replace

    from boxmunge.staged_release import new_meta, slot_dir, write_meta
    slot = slot_dir(paths, name)
    slot.mkdir(parents=True)
    meta = replace(new_meta("bundle", f"{name}-v1", None), state=state,
                   switch_rc=0 if state == "retired" else None)
    write_meta(slot, meta)
    paths.project_deploy_state(name).parent.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state(name).write_text(json.dumps({"project_id": "01ABC"}))
    add_project(name, paths)


def test_a_project_only_ever_staged_is_awaiting_not_damaged(paths) -> None:
    _staged_only(paths, "fresh")
    assert classify("fresh", paths) is Inventory.AWAITING


def test_an_unreadable_deploy_record_counts_as_a_deploy(paths, fleet) -> None:
    (fleet / "manifest.yml").unlink()
    paths.project_deploy_state(DAMAGED).write_text("{not json")
    assert classify(DAMAGED, paths) is Inventory.DAMAGED


def test_status_shows_a_staged_only_project_as_staged(paths, fleet) -> None:
    from boxmunge.commands.status import collect_status
    _staged_only(paths, "fresh")
    snap = collect_status(paths)
    rows = {r["project"]: r for r in snap.rows}
    assert rows["fresh"]["state"] == "staged"
    assert rows[WAITING]["state"] == "pre_registered"
    assert "fresh" not in {n for n, _ in snap.failures}


def test_status_names_the_next_step_for_a_staged_only_project(paths, capsys) -> None:
    from boxmunge.commands.status import run_status
    _staged_only(paths, "fresh")
    assert run_status(paths) == 0
    out = capsys.readouterr()
    assert "STAGED (not live)" in out.out and "ERROR" not in out.out + out.err
    assert "boxmunge promote fresh" in out.out


@pytest.mark.parametrize("state, step", [
    ("starting", "boxmunge unstage fresh"),
    ("retired", "Run `boxmunge promote fresh` again"),
])
def test_the_staged_next_step_follows_the_slot_state(paths, state, step) -> None:
    from boxmunge.commands.status import collect_status, display_rows
    _staged_only(paths, "fresh", state)
    [row] = display_rows(collect_status(paths).rows)
    assert row["raw_status"] == "staged" and step in row["next_step"]


def test_an_unreadable_staged_release_is_an_error_row(paths) -> None:
    from boxmunge.commands.status import collect_status
    _staged_only(paths, "fresh")
    (paths.project_releases("fresh") / "staged" / "meta.json").write_text("{not json")
    snap = collect_status(paths)
    [row] = snap.rows
    assert row["state"] == "error" and "staged release is unreadable" in row["error"]
    assert [n for n, _ in snap.failures] == ["fresh"]


def test_project_get_calls_a_staged_only_project_staged(paths) -> None:
    from boxmunge.api.actions.project import _lifecycle
    assert _lifecycle("fresh", paths, has_dir=True, deployed=False, staged=True,
                      paused=False, quarantined=False) == "staged"
    assert _lifecycle("fresh", paths, has_dir=True, deployed=False, staged=False,
                      paused=False, quarantined=False) == "pre_registered"
