"""The automatic commit never guesses across a missing or bad health record."""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from boxmunge.userns import autocommit as auto
from boxmunge.userns import soak_ledger as ledger
from boxmunge.userns.journal import COMMIT_STARTED, FORWARD, Journal, load_journal, save_journal

START = datetime(2026, 12, 1, tzinfo=timezone.utc)
NOW = START + timedelta(hours=49)


@pytest.fixture
def ready(paths, monkeypatch):
    monkeypatch.setattr("boxmunge.userns.soak_faults.running_faults", lambda paths, journal: [])
    save_journal(paths, Journal(FORWARD, "applied", 1048576, applied_at=START.isoformat()))
    ledger.write_private(paths, ledger.LEDGER, {
        "version": 1, "applied_at": START.isoformat(), "first_tick": START.isoformat(),
        "last_tick": NOW.isoformat(), "max_gap_s": 300, "last_bad": None})
    monkeypatch.setattr(auto, "fresh_health", lambda paths: [])
    alerts = Mock(return_value=True)
    monkeypatch.setattr(auto, "notify", alerts)
    audit = Mock()
    monkeypatch.setattr(auto, "AuditLog", lambda *a, **kw: audit)
    commits = []
    def commit(p, **kwargs):
        commits.append(kwargs)
        j = load_journal(p)
        j.phase = "committed"
        save_journal(p, j)
    monkeypatch.setattr(auto, "commit", commit)
    return commits, alerts, audit


def test_clean_record_commits_and_records_both_outcomes(paths, ready):
    commits, alerts, audit = ready
    assert auto.run_auto(paths, now=NOW) == 0
    assert load_journal(paths).phase == "committed"
    assert commits == [{"now": NOW, "alert": False}]
    assert [c.args[0]["outcome"] for c in audit.append.call_args_list] == ["accepted", "succeeded"]
    assert alerts.call_args.kwargs["priority"] == 0
    assert "committed automatically" in paths.log_file.read_text()


def test_not_yet_time_is_silent(paths, ready):
    commits, alerts, audit = ready
    assert auto.run_auto(paths, now=START + timedelta(hours=47)) == 0
    assert commits == [] and not alerts.called and not audit.append.called


@pytest.mark.parametrize("reason", ["docker: unavailable", "docker-userns: daemon disagrees"])
def test_fresh_health_blocks_and_alerts_at_most_once_daily(paths, ready, monkeypatch, reason):
    commits, alerts, _ = ready
    monkeypatch.setattr(auto, "fresh_health", lambda paths: [reason])
    auto.run_auto(paths, now=NOW)
    auto.run_auto(paths, now=NOW + timedelta(minutes=5))
    assert commits == [] and alerts.call_count == 1
    assert alerts.call_args.kwargs["priority"] == 1 and reason in alerts.call_args.args[2]
    assert reason in auto.blocked_reason(paths, load_journal(paths), NOW)


def test_bad_health_within_24_hours_blocks(paths, ready):
    commits, alerts, _ = ready
    doc = ledger.read_private(paths, ledger.LEDGER)
    doc["last_bad"] = {"at": (NOW - timedelta(hours=23)).isoformat(), "what": ["docker: stopped"]}
    ledger.write_private(paths, ledger.LEDGER, doc)
    auto.run_auto(paths, now=NOW)
    assert not commits and "docker: stopped" in alerts.call_args.args[2]


@pytest.mark.parametrize("change", ["missing", "unreadable", "gap", "stale", "future", "other"])
def test_missing_or_stale_coverage_never_commits(paths, ready, change):
    commits, alerts, _ = ready
    doc = ledger.read_private(paths, ledger.LEDGER)
    path = paths.upgrade_root / ledger.LEDGER
    if change == "missing":
        path.unlink()
    elif change == "unreadable":
        path.write_text("{")
    else:
        if change == "gap": doc["max_gap_s"] = 3601
        if change == "stale": doc["last_tick"] = (NOW - timedelta(minutes=16)).isoformat()
        if change == "future": doc["last_tick"] = (NOW + timedelta(minutes=6)).isoformat()
        if change == "other": doc["applied_at"] = (START - timedelta(days=2)).isoformat()
        ledger.write_private(paths, ledger.LEDGER, doc)
    auto.run_auto(paths, now=NOW)
    expected = "health record stale or missing"
    assert not commits and expected in alerts.call_args.args[2]
    assert "boxmunge-upgrade userns-commit" in alerts.call_args.args[2]


@pytest.mark.parametrize("marker", ["probation", "env-a/upgrade-inflight", "env-b/upgrade-inflight",
                                   "env-a/rollback-inflight", "env-b/rollback-inflight"])
def test_probation_and_markers_silently_defer(paths, ready, marker):
    commits, alerts, _ = ready
    path = paths.probation if marker == "probation" else paths.root / marker
    path.parent.mkdir(exist_ok=True, parents=True)
    path.touch()
    auto.run_auto(paths, now=NOW)
    assert not commits and not alerts.called


def test_stopped_commit_resumes_after_next_hour_with_coverage(paths, ready, monkeypatch):
    commits, alerts, audit = ready
    attempts = []
    def resume(p, **kw):
        attempts.append(kw)
        j = load_journal(p)
        if len(attempts) == 1:
            j.items[COMMIT_STARTED] = "100"
            save_journal(p, j)
            raise auto.MigrationError("disk busy")
        j.phase = "committed"
        save_journal(p, j)
    monkeypatch.setattr(auto, "commit", resume)
    auto.run_auto(paths, now=NOW)
    assert load_journal(paths).items[COMMIT_STARTED] == "100"
    assert "disk busy" in load_journal(paths).items[auto.BLOCKED_ITEM]
    for minute in range(5, 61, 5):
        ledger.record_tick(paths, [], now=NOW + timedelta(minutes=minute))
    auto.run_auto(paths, now=NOW + timedelta(hours=1))
    assert len(attempts) == 2 and load_journal(paths).phase == "committed"
    assert auto.BLOCKED_ITEM not in load_journal(paths).items
    assert [c.kwargs["priority"] for c in alerts.call_args_list] == [1, 0]
    assert [c.args[0]["outcome"] for c in audit.append.call_args_list] == ["accepted", "failed", "accepted", "succeeded"]


def test_unexpected_exception_alerts_and_propagates(paths, ready, monkeypatch):
    _, alerts, _ = ready
    def broken(*args, **kw): raise RuntimeError("unexpected bug")
    monkeypatch.setattr(auto, "commit", broken)
    with pytest.raises(RuntimeError, match="unexpected bug"):
        auto.run_auto(paths, now=NOW)
    assert alerts.call_args.kwargs["priority"] == 1
    assert "RuntimeError" in alerts.call_args.args[2]


def test_new_health_check_does_not_reuse_a_recovered_failure(paths, ready, monkeypatch):
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["docker: down"])
    auto.run_auto(paths, now=NOW)
    monkeypatch.setattr(auto, "fresh_health", lambda paths: [])
    auto.run_auto(paths, now=NOW + timedelta(minutes=1))
    assert load_journal(paths).phase == "committed"


def test_audit_acceptance_must_succeed_before_commit(paths, ready):
    commits, alerts, audit = ready
    audit.append.side_effect = RuntimeError("log cannot append")
    with pytest.raises(RuntimeError, match="log cannot append"):
        auto.run_auto(paths, now=NOW)
    assert not commits and alerts.call_args.kwargs["priority"] == 1


def report(rows):
    from boxmunge.commands.health_cmd import HealthCheck, HealthReport
    doc = HealthReport([HealthCheck(*r) for r in rows])
    return subprocess.CompletedProcess([], doc.exit_code, doc.format_json(), "")


@pytest.mark.parametrize("response, expected", [
    (report([("docker-userns", "ok", "remapped")]), []),
    (report([("docker-userns", "warn", "bad mapping")]), ["docker-userns: bad mapping"]),
    (report([("docker-userns", "ok", "remapped"), ("docker", "error", "down")]), ["docker: down"]),
    (subprocess.CompletedProcess([], 0, "{}", ""), ["no valid report"]),
    (subprocess.CompletedProcess([], 0, "not json", ""), ["no valid report"]),
    (report([("docker", "ok", "up")]), ["docker-userns row is missing"]),
    (subprocess.CompletedProcess([], 0, json.dumps({"checks": [{"name": "docker-userns", "status": "ok", "detail": "x"}], "exit_code": 2, "healthy": False}), ""), ["disagrees"]),
])
def test_fresh_health_validates_report_and_rows(paths, monkeypatch, response, expected):
    real_fresh = auto.fresh_health
    calls = Mock(return_value=response)
    monkeypatch.setattr(auto.subprocess, "run", calls)
    bad = real_fresh(paths)
    assert all(any(piece in row for row in bad) for piece in expected)
    if not expected: assert bad == []
    assert calls.call_args.kwargs["timeout"] == 180
    assert calls.call_args.args[0][-2:] == ["health", "--json"]


def test_fresh_health_timeout_blocks(paths, monkeypatch):
    monkeypatch.setattr(auto.subprocess, "run", Mock(side_effect=subprocess.TimeoutExpired("health", 180)))
    assert "timed out" in auto.fresh_health(paths)[0]


def test_ledger_records_host_errors_with_project_errors(paths, ready, monkeypatch):
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["ufw: inactive"])
    ledger.finish_tick(paths, 2, ["shop"])
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["last_bad"]["what"] == ["ufw: inactive", "check-all: shop"]
    assert (paths.upgrade_root / ledger.LEDGER).stat().st_mode & 0o777 == 0o600
    assert paths.upgrade_root.stat().st_mode & 0o777 == 0o700


def test_ledger_does_not_refresh_without_a_valid_report(paths, ready, monkeypatch):
    # Invalid reports are bad records, never a clean tick.
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["fresh health has no valid report"])
    ledger.finish_tick(paths, 0, [])
    assert ledger.read_private(paths, ledger.LEDGER)["last_bad"]["what"]


@pytest.mark.parametrize("state", ["activating", "inactive"])
def test_finish_tick_inside_health_service_preserves_soak_coverage(paths, monkeypatch, state):
    from boxmunge.health_checks import hardening

    save_journal(paths, Journal(FORWARD, "applied", 1048576, applied_at=START.isoformat()))
    monkeypatch.setattr("boxmunge.userns.soak_faults.running_faults", lambda paths, journal: [])

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(ledger, "datetime", Clock)
    first = NOW - timedelta(minutes=5)
    ledger.record_tick(paths, [], now=first)

    def systemctl(args, timeout):
        if args[1] == "show" and args[-1] == "boxmunge-health.timer":
            return Mock(returncode=0, stdout="NextElapseUSecRealtime=n/a\n"
                        "NextElapseUSecMonotonic=0\nUnit=boxmunge-health.service\n")
        if args[-1] == "boxmunge-health.service":
            return Mock(returncode=0, stdout=f"ActiveState={state}\n")
        return Mock(returncode=0, stdout="NextElapseUSecMonotonic=5min\n")

    def health_stub(args, **kwargs):
        assert args == [str(paths.root / "bin" / "boxmunge-server"), "health", "--json"]
        check = hardening.check_systemd_timers()
        return report([("docker-userns", "ok", "remapped"),
                       (check.name, check.status, check.detail)])

    monkeypatch.setattr(hardening, "_run", systemctl)
    monkeypatch.setattr(auto.subprocess, "run", health_stub)
    ledger.finish_tick(paths, 0, [])
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["last_tick"] == NOW.isoformat()
    if state == "activating":
        assert doc["first_tick"] == first.isoformat()
        assert doc["last_bad"] is None
        assert "last_reset" not in doc
        assert ledger.reset_detail(paths, START.isoformat()) == ""
    else:
        assert doc["first_tick"] == NOW.isoformat()
        assert "boxmunge-health.timer has no next elapse" in doc["last_reset"]["what"][0]


def test_shipped_timer_and_service_contract():
    repo = Path(__file__).parents[1]
    timer = (repo / "systemd/boxmunge-userns-commit.timer").read_text()
    service = (repo / "systemd/boxmunge-userns-commit.service").read_text()
    assert all(value in timer for value in ("OnCalendar=hourly", "Persistent=true", "RandomizedDelaySec=10m"))
    assert "boxmunge-upgrade userns-commit --auto" in service
    assert "TimeoutStartSec=6h" in service


def test_full_check_all_keeps_coverage_when_resuming_a_commit(paths, ready, monkeypatch):
    from boxmunge.commands import check_all
    from boxmunge.commands.health_cmd import HealthCheck
    from boxmunge.health_checks import userns
    from boxmunge import backup_alerts
    from boxmunge.health_checks import retention_holds
    j = load_journal(paths)
    j.items[COMMIT_STARTED] = "100"
    save_journal(paths, j)
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_host_config_usable", lambda paths: True)
    monkeypatch.setattr(check_all, "_watch_certificates", lambda paths: True)
    monkeypatch.setattr(userns, "alert_docker_userns", lambda paths: HealthCheck("docker-userns", "error", "commit stopped"))
    monkeypatch.setattr(backup_alerts, "alert_backups", lambda paths: None)
    monkeypatch.setattr(retention_holds, "alert_retention_holds", lambda paths: None)
    from boxmunge import backup_adopt
    monkeypatch.setattr(backup_adopt, "retry_pending", lambda paths: None)
    real_record = ledger.record_tick
    monkeypatch.setattr(ledger, "record_tick", lambda p, what: real_record(p, what, now=NOW + timedelta(minutes=5)))
    assert check_all.run_check_all(paths, read_only=False) == 2
    assert ledger.read_private(paths, ledger.LEDGER)["last_bad"] is None
    for minute in range(10, 61, 5):
        real_record(paths, [], now=NOW + timedelta(minutes=minute))
    assert auto.run_auto(paths, now=NOW + timedelta(hours=1)) == 0
    assert load_journal(paths).phase == "committed"


@pytest.mark.parametrize("error", [auto.MigrationError, OSError, auto.DockerError,
                                   auto.RemapError, auto.ImageError, auto.NotDurable])
def test_operational_commit_failure_is_a_daily_block(paths, ready, monkeypatch, error):
    _, alerts, audit = ready
    def fail(*args, **kw):
        if error is auto.DockerError:
            raise error(["ctr", "images"], 1, "busy")
        raise error("store busy")
    monkeypatch.setattr(auto, "commit", fail)
    auto.run_auto(paths, now=NOW)
    auto.run_auto(paths, now=NOW + timedelta(minutes=1))
    assert alerts.call_count == 1
    assert audit.append.call_args.args[0]["outcome"] == "failed"


def test_alert_suppression_is_global_when_blocking_reason_changes(paths, ready, monkeypatch):
    _, alerts, _ = ready
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["docker: down"])
    auto.run_auto(paths, now=NOW)
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["ufw: inactive"])
    auto.run_auto(paths, now=NOW + timedelta(minutes=1))
    assert alerts.call_count == 1
    assert "ufw: inactive" in load_journal(paths).items[auto.BLOCKED_ITEM]


def test_soak_state_keeps_the_journal_schema_compatible(paths):
    from dataclasses import fields
    from boxmunge.userns.journal import _validate
    assert [f.name for f in fields(Journal)] == [
        "direction", "phase", "offset", "daemon_json", "daemon_json_owner", "prior_store",
        "inventory", "rollback_inventory", "items", "timers", "image_map", "setid",
        "caddyfile_mode", "applied_at", "failed", "fresh_install"]
    save_journal(paths, Journal(FORWARD, "applied", 1048576, applied_at=START.isoformat(),
                                items={"offsite-ack": "ack", "upgrade-step": "0.13.0"}))
    assert _validate(json.loads(paths.userns_journal.read_text())).items["offsite-ack"] == "ack"


def test_a_bad_record_older_than_24_hours_allows_commit(paths, ready):
    doc = ledger.read_private(paths, ledger.LEDGER)
    doc["last_bad"] = {"at": (NOW - timedelta(hours=25)).isoformat(), "what": ["old issue"]}
    ledger.write_private(paths, ledger.LEDGER, doc)
    assert auto.run_auto(paths, now=NOW) == 0
    assert load_journal(paths).phase == "committed"


def test_group_readable_ledger_is_not_trusted(paths, ready):
    commits, alerts, _ = ready
    (paths.upgrade_root / ledger.LEDGER).chmod(0o640)
    auto.run_auto(paths, now=NOW)
    assert not commits and "0600" in alerts.call_args.args[2]


def test_broken_marker_symlink_also_defers(paths, ready):
    commits, alerts, _ = ready
    paths.probation.parent.mkdir(parents=True, exist_ok=True)
    paths.probation.symlink_to(paths.root / "absent")
    auto.run_auto(paths, now=NOW)
    assert not commits and not alerts.called



def test_blocked_reason_uses_journal_without_a_third_state_file(paths, ready, monkeypatch):
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["docker: unavailable"])
    auto.run_auto(paths, now=NOW)
    assert load_journal(paths).items[auto.BLOCKED_ITEM] == "docker: unavailable"
    assert {p.name for p in paths.upgrade_root.glob("*.json")} == {
        "userns-migration.json", "userns-soak.json"}
    alerts = json.loads((paths.state / "userns-alert.json").read_text())
    assert alerts["autocommit"] == NOW.isoformat()


def test_unreadable_journal_stays_untouched_and_alerts_daily(paths, ready):
    commits, alerts, _ = ready
    paths.userns_journal.write_text("{malformed")
    auto.run_auto(paths, now=NOW)
    auto.run_auto(paths, now=NOW + timedelta(hours=1))
    assert alerts.call_count == 1 and not commits
    auto.run_auto(paths, now=NOW + timedelta(hours=25))
    assert alerts.call_count == 2
    assert paths.userns_journal.read_text() == "{malformed"
    assert "cannot read migration journal" in alerts.call_args.args[2]
    assert not (paths.upgrade_root / "userns-autocommit.json").exists()


@pytest.mark.parametrize("ledger_state", ["stale", "restarted"])
def test_a_stopped_commit_resumes_without_new_coverage(paths, ready, ledger_state):
    # A reboot of over an hour during the commit leaves a stale or restarted
    # record; part of the old root is gone, so there is nothing to protect.
    commits, alerts, _ = ready
    later = NOW + timedelta(hours=3)
    doc = ledger.read_private(paths, ledger.LEDGER)
    if ledger_state == "restarted":
        doc["first_tick"] = doc["last_tick"] = later.isoformat()
    ledger.write_private(paths, ledger.LEDGER, doc)
    j = load_journal(paths)
    j.items[COMMIT_STARTED] = "100"
    save_journal(paths, j)
    assert auto.run_auto(paths, now=later) == 0
    assert commits == [{"now": later, "alert": False}]
    assert load_journal(paths).phase == "committed"


@pytest.mark.parametrize("ledger_state", ["stale", "restarted"])
def test_applied_migration_waits_for_restarted_coverage_and_alerts_on_staleness(paths, ready, ledger_state):
    commits, alerts, _ = ready
    later = NOW + timedelta(hours=3)
    doc = ledger.read_private(paths, ledger.LEDGER)
    if ledger_state == "restarted":
        doc["first_tick"] = doc["last_tick"] = later.isoformat()
    ledger.write_private(paths, ledger.LEDGER, doc)
    assert auto.run_auto(paths, now=later) == 0
    assert commits == [] and load_journal(paths).phase == "applied"
    if ledger_state == "restarted":
        assert auto.BLOCKED_ITEM not in load_journal(paths).items
        alerts.assert_not_called()
    else:
        assert "health record stale" in load_journal(paths).items[auto.BLOCKED_ITEM]


def test_a_busy_alert_lock_still_keeps_the_reason_and_logs(paths, ready, monkeypatch):
    from boxmunge.fileutil import LockError
    from boxmunge.health_checks import userns as hc
    commits, alerts, _ = ready
    def busy(*args, **kw):
        raise LockError("userns-alert.lock is busy")
    monkeypatch.setattr(hc, "alert_once", busy)
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["docker: unavailable"])
    assert auto.run_auto(paths, now=NOW) == 0
    assert load_journal(paths).items[auto.BLOCKED_ITEM] == "docker: unavailable"
    assert not commits and not alerts.called
    assert "alert not sent: userns-alert.lock is busy" in paths.log_file.read_text()


def test_a_failed_journal_save_is_logged_and_the_alert_still_goes_once(paths, ready, monkeypatch):
    _, alerts, _ = ready
    def broken(*args, **kw):
        raise OSError("read-only file system")
    monkeypatch.setattr(auto, "save_journal", broken)
    auto._blocked(paths, "docker: unavailable", NOW)
    assert alerts.call_count == 1
    assert "Cannot record the automatic commit reason in the journal: read-only file system" \
        in paths.log_file.read_text()


def test_between_migration_due_and_coverage_due_is_quiet(paths, ready):
    commits, alerts, audit = ready
    doc = ledger.read_private(paths, ledger.LEDGER)
    doc["first_tick"] = (START + timedelta(hours=2)).isoformat()
    ledger.write_private(paths, ledger.LEDGER, doc)
    assert auto.run_auto(paths, now=NOW) == 0
    assert not commits and not alerts.called and not audit.append.called
    assert auto.BLOCKED_ITEM not in load_journal(paths).items


def test_timer_health_and_blocked_reason_share_commit_due(paths, ready, monkeypatch):
    from boxmunge.health_checks import userns
    calls = []
    due = NOW + timedelta(hours=2)
    def commit_due(p, applied_at, applied):
        calls.append((p, applied_at, applied))
        return due
    monkeypatch.setattr(ledger, "commit_due", commit_due)
    monkeypatch.setattr(userns, "_is_root", lambda: True)
    j = load_journal(paths)
    j.items[auto.BLOCKED_ITEM] = "old failure"
    save_journal(paths, j)
    auto.run_auto(paths, now=NOW)
    assert auto.blocked_reason(paths, j, NOW) is None
    check = userns._journal_check(paths, NOW)
    assert check.status == "ok" and f"soaking until {due.isoformat()}" in check.detail
    assert calls == [(paths, START.isoformat(), START)] * 3
    commits, alerts, _ = ready
    assert not commits and not alerts.called


@pytest.mark.parametrize("reset", ["invalid", {"at": START.isoformat(), "what": "not a list"},
                                   {"at": NOW.isoformat(), "what": ["pgapp/db restarting"]}])
def test_invalid_reset_record_blocks_commit_and_is_reported_in_health(paths, ready, monkeypatch, reset):
    from boxmunge.health_checks import userns
    doc = ledger.read_private(paths, ledger.LEDGER)
    doc["last_reset"] = reset
    ledger.write_private(paths, ledger.LEDGER, doc)
    auto.run_auto(paths, now=NOW)
    commits, alerts, _ = ready
    assert not commits and "last_reset" in alerts.call_args.args[2]
    monkeypatch.setattr(userns, "_is_root", lambda: True)
    check = userns._journal_check(paths, NOW)
    assert check.status == "error" and "last_reset" in check.detail


@pytest.mark.parametrize("fault", ["pgapp/db not running (was running at migration)",
                                   "crowdsec.service not running"])
def test_current_running_fault_blocks_irreversible_commit(paths, ready, monkeypatch, fault):
    commits, alerts, _ = ready
    monkeypatch.setattr("boxmunge.userns.soak_faults.running_faults", lambda paths, journal: [fault])
    auto.run_auto(paths, now=NOW)
    assert not commits and fault in alerts.call_args.args[2]
