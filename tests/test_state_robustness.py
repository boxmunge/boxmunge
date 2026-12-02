"""One project's damaged state is isolated, reported and never stops the fleet.

Covers the readers (deeply nested JSON, non-text timestamps, timezone-less
stamps in the backup alert record) and the loops that call them (check-all,
container-update).
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
import yaml

from boxmunge import backup_alerts
from boxmunge.backup_evidence import Evidence, pending_live, project_evidence
from boxmunge.commands import container_update_cmd
from boxmunge.commands.check_all import run_check_all
from boxmunge.commands.container_update_cmd import update_project
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.cve.quarantine import QuarantineError, read_quarantine_state
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError, read_state
from tests.backup_alert_helpers import Alerts, backed_up_project

CONFIG = "hostname: box.example.com\nadmin_email: ops@example.com\n"
NESTED = "[" * 100_000 + "]" * 100_000
NOW = datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc)


def _write_project(paths: BoxPaths, name: str) -> None:
    paths.project_dir(name).mkdir(parents=True, exist_ok=True)
    paths.project_manifest(name).write_text(yaml.dump({
        "schema_version": 3, "id": "01TEST", "project": name,
        "source": "bundle", "hosts": [f"{name}.example.com"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))


@pytest.fixture
def fleet(paths: BoxPaths) -> BoxPaths:
    paths.config_file.write_text(CONFIG)
    for name in ("aaa", "bbb", "ccc"):
        _write_project(paths, name)
    return paths


def _checked(paths: BoxPaths, name: str) -> bool:
    return paths.project_health_state(name).exists()


def test_state_nested_too_deep_is_a_state_error(tmp_path) -> None:
    f = tmp_path / "s.json"
    f.write_text(NESTED)
    with pytest.raises(StateError, match="Cannot read state file"):
        read_state(f)


def test_quarantine_state_nested_too_deep_is_a_quarantine_error(paths: BoxPaths) -> None:
    path = paths.project_quarantine_state("aaa")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(NESTED)
    with pytest.raises(QuarantineError):
        read_quarantine_state("aaa", paths)


def test_check_all_goes_on_past_a_project_with_nested_state(fleet: BoxPaths, capsys) -> None:
    fleet.project_health_state("aaa").parent.mkdir(parents=True, exist_ok=True)
    fleet.project_health_state("aaa").write_text(NESTED)
    rc = run_check_all(fleet, read_only=False)
    err = capsys.readouterr().err
    assert "aaa" in err and rc != 0
    assert _checked(fleet, "bbb") and _checked(fleet, "ccc")


def test_check_all_goes_on_past_a_non_text_start_time(fleet: BoxPaths, capsys) -> None:
    fleet.project_health_state("aaa").write_text(json.dumps({"status": "critical_stopped"}))
    fleet.project_deploy_state("aaa").parent.mkdir(parents=True, exist_ok=True)
    fleet.project_deploy_state("aaa").write_text(json.dumps({"last_started_at": 1}))
    rc = run_check_all(fleet, read_only=False)
    assert "aaa" in capsys.readouterr().err and rc != 0
    assert _checked(fleet, "bbb") and _checked(fleet, "ccc")


def test_check_all_reports_an_unexpected_error_and_checks_the_rest(
        fleet: BoxPaths, capsys) -> None:
    real = run_check_all.__globals__["_check_project"]

    def check(name, *args):
        if name == "aaa":
            raise TypeError("unexpected")
        return real(name, *args)
    with patch.dict(run_check_all.__globals__, {"_check_project": check}):
        rc = run_check_all(fleet, read_only=False)
    err = capsys.readouterr().err
    assert "aaa" in err and "unexpected" in err and rc != 0
    assert _checked(fleet, "bbb") and _checked(fleet, "ccc")


def test_a_failing_backup_alert_pass_is_reported_and_projects_are_still_checked(
        fleet: BoxPaths, capsys) -> None:
    def broken(paths):
        raise TypeError("naive minus aware")
    with patch.object(backup_alerts, "alert_backups", broken):
        rc = run_check_all(fleet, read_only=False)
    err = capsys.readouterr().err
    assert "the backup alerts failed" in err and "naive minus aware" in err and rc != 0
    assert all(_checked(fleet, n) for n in ("aaa", "bbb", "ccc"))


def test_a_pending_stamp_without_a_timezone_is_a_state_error(paths: BoxPaths) -> None:
    backed_up_project(paths, "shop")
    paths.project_backup_state("shop").parent.mkdir(parents=True, exist_ok=True)
    paths.project_backup_state("shop").write_text(json.dumps({
        "failing_since": "2026-11-30T02:00:00+00:00", "failure": "x",
        "pending": {"failing": "2026-11-30T02:00:00+00:00"},
        "pending_at": {"failing": "2026-11-30T02:00:00"}}))
    with pytest.raises(StateError, match="no timezone"):
        project_evidence(paths, "shop")


def test_pending_live_treats_a_naive_stamp_as_not_live() -> None:
    record = Evidence(pending={"failing": "r"}, pending_at={"failing": "2026-11-30T02:00:00"})
    assert pending_live(record, "failing", "r", NOW) is False


def test_backup_alerts_with_a_naive_stamp_do_not_stop_check_all(paths: BoxPaths) -> None:
    paths.config_file.write_text(CONFIG)
    backed_up_project(paths, "shop")
    paths.project_backup_state("shop").parent.mkdir(parents=True, exist_ok=True)
    paths.project_backup_state("shop").write_text(json.dumps({
        "failing_since": "2026-11-30T02:00:00+00:00", "failure": "x",
        "pending": {"failing": "2026-11-30T02:00:00+00:00"},
        "pending_at": {"failing": "2026-11-30T02:00:00"}}))
    _write_project(paths, "bbb")
    with patch.object(backup_alerts, "notify", Alerts()):
        run_check_all(paths, read_only=False)
    assert _checked(paths, "bbb")


def test_backup_alerts_isolate_a_project_whose_alert_pass_raises(
        paths: BoxPaths, capsys) -> None:
    backed_up_project(paths, "shop")
    with patch.object(backup_alerts, "standing", side_effect=TypeError("boom")):
        backup_alerts.deliver(paths, Alerts(), now=NOW)   # must not raise


def _target(paths: BoxPaths, name: str) -> UpdateTarget:
    return UpdateTarget(name=name, project_dir=paths.project_dir(name),
                        compose_files=["compose.yml"], strategy="leave_broken",
                        has_backup=False, cooldown_hours=24)


def test_container_update_reports_a_project_whose_state_cannot_be_read(
        fleet: BoxPaths) -> None:
    with patch.object(container_update_cmd, "is_blocked",
                      side_effect=StateError("damaged health record")):
        result = update_project(fleet, _target(fleet, "aaa"), dry_run=False)
    assert result["name"] == "aaa" and result["status"] == "failed"
    assert "damaged health record" in result["reason"]


def test_a_project_failure_is_logged_with_its_traceback(paths: BoxPaths) -> None:
    from boxmunge import fleet
    try:
        raise TypeError("boom")
    except TypeError as e:
        err = e
    with patch.object(fleet, "log_error") as log:
        fleet.report_project_failure("check-all", "aaa", err, paths)
    assert "Traceback" in log.call_args.kwargs["detail"]["traceback"]
    assert "TypeError: boom" in log.call_args.kwargs["detail"]["traceback"]


def test_a_failing_pre_pass_is_logged_once_a_day_with_a_traceback(
        fleet: BoxPaths, capsys) -> None:
    from boxmunge.commands import check_all

    def broken(paths):
        raise TypeError("naive minus aware")
    with patch.object(backup_alerts, "alert_backups", broken), \
            patch.object(check_all, "log_error") as log:
        for _ in range(3):
            run_check_all(fleet, read_only=False)
    assert log.call_count == 1
    assert "naive minus aware" in log.call_args.kwargs["detail"]["traceback"]
    assert capsys.readouterr().err.count("the backup alerts failed") == 3   # stderr every tick


def test_a_failure_after_a_successful_update_keeps_the_update_result(fleet: BoxPaths) -> None:
    ok = {"name": "aaa", "status": "succeeded", "recreated": True}
    with patch.object(container_update_cmd, "_update_project_locked", return_value=dict(ok)), \
            patch.object(container_update_cmd, "rebuild_after_update",
                         side_effect=RuntimeError("rebuild broke")), \
            patch.object(container_update_cmd, "log_error") as log:
        result = update_project(fleet, _target(fleet, "aaa"), dry_run=False)
    assert result["status"] == "succeeded" and result["recreated"] is True
    assert "rebuild broke" in result["follow_up_error"]
    assert "Traceback" in log.call_args.kwargs["detail"]["traceback"]


def test_the_unfinished_removal_advice_names_both_ways_out() -> None:
    from boxmunge.project_registry import forget_advice
    text = forget_advice("gone")
    assert "boxmunge project-delete gone" in text and "project-forget gone" in text
