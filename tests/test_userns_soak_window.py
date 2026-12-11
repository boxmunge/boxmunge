"""Coverage restarts after a gap or a late start, and then commits."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest

from boxmunge.userns import autocommit as auto
from boxmunge.userns import soak_ledger as ledger
from boxmunge.userns.journal import FORWARD, Journal, load_journal, save_journal

APPLIED = datetime(2026, 12, 1, tzinfo=timezone.utc)
TICK = timedelta(minutes=5)


@pytest.fixture
def box(paths, monkeypatch):
    monkeypatch.setattr("boxmunge.userns.soak_faults.running_faults", lambda paths, journal: [])
    save_journal(paths, Journal(FORWARD, "applied", 1048576, applied_at=APPLIED.isoformat()))
    monkeypatch.setattr(auto, "fresh_health", lambda paths: [])
    alerts = Mock(return_value=True)
    monkeypatch.setattr(auto, "notify", alerts)
    monkeypatch.setattr(auto, "AuditLog", lambda *a, **kw: Mock())

    def commit(p, **kwargs):
        j = load_journal(p)
        j.phase = "committed"
        save_journal(p, j)
    monkeypatch.setattr(auto, "commit", commit)
    return alerts


def tick_through(paths, start, end):
    at = start
    while at <= end:
        ledger.record_tick(paths, [], now=at)
        at += TICK
    return at - TICK


def test_late_first_tick_commits_after_48_hours_of_coverage(paths, box):
    # The bridge applied the migration; 0.13's check-all first ticks days later.
    first = APPLIED + timedelta(days=3)
    last = tick_through(paths, first, first + timedelta(hours=47))
    auto.run_auto(paths, now=last)
    assert load_journal(paths).phase == "applied"
    box.assert_not_called()
    assert auto.BLOCKED_ITEM not in load_journal(paths).items
    last = tick_through(paths, last + TICK, first + timedelta(hours=48, minutes=5))
    assert auto.run_auto(paths, now=last) == 0
    assert load_journal(paths).phase == "committed"


def test_a_gap_restarts_the_coverage_window(paths, box):
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=20))
    resumed = last + timedelta(hours=2)  # powered off
    ledger.record_tick(paths, [], now=resumed)
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["first_tick"] == resumed.isoformat() and doc["max_gap_s"] == 0
    assert doc["last_reset"] == {"at": resumed.isoformat(),
                                 "what": ["health coverage gap of 7200 seconds"]}
    last = tick_through(paths, resumed + TICK, APPLIED + timedelta(hours=49))
    assert auto.blocked_reason(paths, load_journal(paths), last) is None
    last = tick_through(paths, last + TICK, resumed + timedelta(hours=48))
    assert auto.blocked_reason(paths, load_journal(paths), last) is None


def test_clock_going_backwards_is_a_gap_not_an_error(paths, box):
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=10))
    ledger.record_tick(paths, ["docker: stopped"], now=last)
    earlier = last - timedelta(hours=3)
    ledger.record_tick(paths, [], now=earlier)
    ledger.record_tick(paths, [], now=earlier + TICK)
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["first_tick"] == earlier.isoformat()
    assert doc["last_tick"] == (earlier + TICK).isoformat()
    assert doc["last_bad"]["at"] == earlier.isoformat()
    reason = ledger.ledger_reason(paths, APPLIED.isoformat(), earlier + TICK)
    assert "unhealthy within the last 24 hours" in reason
    assert "clock moved backwards" in ledger.reset_detail(paths, APPLIED.isoformat())


def test_flapping_service_restarts_coverage_and_keeps_the_latest_reason(paths, box):
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=30))
    fault = "pgapp/db restarting (was running at migration)"
    ledger.record_tick(paths, [fault], now=last + TICK)
    recovered = tick_through(paths, last + 2 * TICK, last + timedelta(hours=26))
    assert ledger.ledger_reason(paths, APPLIED.isoformat(), recovered, require_coverage=False) is None
    assert ledger.commit_due(paths, APPLIED.isoformat(), APPLIED) == last + TICK + ledger.COVERAGE
    auto.run_auto(paths, now=recovered)
    assert load_journal(paths).phase == "applied"
    box.assert_not_called()
    ledger.record_tick(paths, [fault], now=recovered + TICK)
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["first_tick"] == (recovered + TICK).isoformat()
    assert doc["last_reset"] == {"at": doc["first_tick"], "what": [fault]}


def test_a_commit_stopped_part_way_alerts_despite_a_routine_block_today(paths, box, monkeypatch):
    from boxmunge.userns.journal import COMMIT_STARTED
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=48))
    monkeypatch.setattr(auto, "fresh_health", lambda paths: ["docker: restarting"])
    auto.run_auto(paths, now=last)
    assert box.call_count == 1
    monkeypatch.setattr(auto, "fresh_health", lambda paths: [])

    def stops_part_way(p, **kwargs):
        j = load_journal(p)
        j.items[COMMIT_STARTED] = "100"
        save_journal(p, j)
        raise auto.MigrationError("disk I/O error")
    monkeypatch.setattr(auto, "commit", stops_part_way)
    last = tick_through(paths, last + TICK, last + timedelta(hours=1))
    auto.run_auto(paths, now=last)
    assert box.call_count == 2
    title, text = box.call_args.args[1:3]
    assert "part-way" in title and "rollback is no longer offered" in text


@pytest.mark.parametrize("status", [1, 2])
def test_unrelated_project_warnings_do_not_mark_the_soak_unhealthy(paths, box, monkeypatch, status):
    from boxmunge.commands import check_all
    from boxmunge.commands.health_cmd import HealthCheck
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(check_all, "_host_config_usable", lambda paths: True)
    monkeypatch.setattr(check_all, "_watch_certificates", lambda paths: True)
    monkeypatch.setattr("boxmunge.health_checks.userns.alert_docker_userns",
                        lambda paths: HealthCheck("docker-userns", "ok", "remapped"))
    monkeypatch.setattr("boxmunge.backup_alerts.alert_backups", lambda paths: None)
    monkeypatch.setattr("boxmunge.health_checks.retention_holds.alert_retention_holds", lambda paths: None)
    monkeypatch.setattr("boxmunge.backup_adopt.retry_pending", lambda paths: None)
    paths.projects.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(check_all, "project_dir_names", lambda paths: ["shop"])
    monkeypatch.setattr(check_all, "_check_project", lambda *a: status)
    check_all.run_check_all(paths, read_only=False)
    bad = ledger.read_private(paths, ledger.LEDGER)["last_bad"]
    assert (bad is not None) == (status == 2)


def test_a_small_backwards_clock_step_keeps_coverage(paths, box):
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=48, minutes=5))
    before = ledger.read_private(paths, ledger.LEDGER)
    stepped = last - timedelta(minutes=2)
    ledger.record_tick(paths, [], now=stepped)
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["first_tick"] == before["first_tick"] == APPLIED.isoformat()
    assert ledger.timestamp(doc["last_tick"]) >= last
    assert ledger.ledger_reason(paths, APPLIED.isoformat(), stepped) is None
    ledger.record_tick(paths, [], now=stepped + TICK)
    assert ledger.read_private(paths, ledger.LEDGER)["first_tick"] == APPLIED.isoformat()


def test_a_larger_backwards_clock_step_restarts_coverage(paths, box):
    last = tick_through(paths, APPLIED, APPLIED + timedelta(hours=48, minutes=5))
    stepped = last - timedelta(minutes=10)
    ledger.record_tick(paths, [], now=stepped)
    doc = ledger.read_private(paths, ledger.LEDGER)
    assert doc["first_tick"] == doc["last_tick"] == stepped.isoformat()
    assert "covers only since" in ledger.ledger_reason(paths, APPLIED.isoformat(), stepped)


def test_the_tick_reads_the_clock_under_the_ledger_lock(paths, box, monkeypatch):
    from contextlib import contextmanager
    events = []
    real_lock = ledger.root_lock

    @contextmanager
    def lock(box, path):
        with real_lock(box, path):
            events.append("locked")
            yield
        events.append("unlocked")

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            events.append("clock")
            return APPLIED + TICK

    monkeypatch.setattr(ledger, "root_lock", lock)
    monkeypatch.setattr(ledger, "datetime", Clock)
    ledger.record_tick(paths, [])
    assert events == ["locked", "clock", "unlocked"]
    assert ledger.read_private(paths, ledger.LEDGER)["last_tick"] == (APPLIED + TICK).isoformat()


def _edge_record(paths, now, last):
    first = now - timedelta(hours=49)
    ledger.write_private(paths, ledger.LEDGER, {
        "version": 1, "applied_at": APPLIED.isoformat(), "first_tick": first.isoformat(),
        "last_tick": last.isoformat(), "max_gap_s": 0, "last_bad": None})


def test_a_last_tick_exactly_one_slack_ahead_is_accepted(paths):
    now = APPLIED + timedelta(hours=50)
    _edge_record(paths, now, now + ledger.CLOCK_SLACK)
    assert ledger.ledger_reason(paths, APPLIED.isoformat(), now) is None


def test_a_last_tick_one_second_past_the_slack_is_inconsistent(paths):
    now = APPLIED + timedelta(hours=50)
    _edge_record(paths, now, now + ledger.CLOCK_SLACK + timedelta(seconds=1))
    assert "inconsistent" in ledger.ledger_reason(paths, APPLIED.isoformat(), now)
