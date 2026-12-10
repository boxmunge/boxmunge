"""Concurrent health and commit alerts preserve each other's daily budget."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Event, current_thread
import hashlib
import json

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.health_checks import userns as health
from boxmunge.userns import autocommit as auto


def test_concurrent_health_and_auto_alerts_preserve_both_daily_budgets(paths, monkeypatch):
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    first_sending, release_first = Event(), Event()
    health_started, health_read = Event(), Event()
    delivered = []
    real_read = health._alert_state

    def read(p, at):
        if current_thread().name.startswith("health-writer"):
            health_read.set()
        return real_read(p, at)

    def send_auto(*args, **kwargs):
        delivered.append("auto")
        first_sending.set()
        assert release_first.wait(3), "first sender was not released"
        return True

    def send_health(*args, **kwargs):
        delivered.append("health")
        return True

    def run_health():
        health_started.set()
        return health.alert_docker_userns(paths, now=now)

    monkeypatch.setattr(health, "_alert_state", read)
    monkeypatch.setattr(auto, "notify", send_auto)
    monkeypatch.setattr(health, "notify", send_health)
    monkeypatch.setattr(health, "check_docker_userns", lambda *a, **kw: HealthCheck(
        "docker-userns", "error", "daemon disagrees"))
    with ThreadPoolExecutor(1, thread_name_prefix="auto-writer") as first, \
            ThreadPoolExecutor(1, thread_name_prefix="health-writer") as second:
        auto_future = first.submit(auto._blocked, paths, "fresh health unavailable", now)
        try:
            assert first_sending.wait(3), "first writer never reached delivery"
            health_future = second.submit(run_health)
            assert health_started.wait(3), "health writer never started"
            assert not health_read.wait(0.1), "health read the ledger before auto persisted its timestamp"
        finally:
            release_first.set()
        auto_future.result(timeout=3)
        assert health_future.result(timeout=3).status == "error"
    key = hashlib.sha256(b"daemon disagrees").hexdigest()[:16]
    assert json.loads((paths.state / "userns-alert.json").read_text()) == {
        "autocommit": now.isoformat(), key: now.isoformat()}
    auto._blocked(paths, "another blocking reason", now + timedelta(hours=1))
    health.alert_docker_userns(paths, now=now + timedelta(hours=1))
    assert delivered == ["auto", "health"]


def test_alert_writer_gives_up_on_a_lock_another_user_holds(paths, monkeypatch):
    import fcntl
    import pytest
    from boxmunge.fileutil import LockError
    monkeypatch.setattr(health, "ALERT_LOCK_WAIT", 0.3)
    paths.state.mkdir(parents=True, exist_ok=True)
    holder = open(paths.state / "userns-alert.lock", "a")  # deploy can create and lock it
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        sent = []
        with pytest.raises(LockError, match="userns-alert.lock was held"):
            health.alert_once(paths, "autocommit", datetime(2026, 12, 1, tzinfo=timezone.utc),
                              lambda: sent.append(True) or True)
        assert sent == []
    finally:
        holder.close()
