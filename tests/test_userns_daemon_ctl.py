"""systemd control of the daemon and the timers (systemctl stubbed)."""
from __future__ import annotations

import subprocess

import pytest

from boxmunge.userns import daemon_ctl
from boxmunge.userns.daemon_ctl import ControlError, SystemdDaemon, SystemdTimers


def _systemctl(monkeypatch, rc_for):
    calls = []

    def fake(*args):
        calls.append(args)
        return subprocess.CompletedProcess(args, rc_for(args), "", "boom")
    monkeypatch.setattr(daemon_ctl, "_systemctl", fake)
    return calls


@pytest.mark.parametrize("returncode", [0, 3, 4])
def test_crowdsec_baseline_records_active_state(monkeypatch, returncode):
    calls = _systemctl(monkeypatch, lambda args: returncode)
    assert daemon_ctl.crowdsec_active() is (returncode == 0)
    assert calls == [("is-active", "--quiet", "crowdsec.service")]


def test_crowdsec_is_not_active_without_systemd(monkeypatch):
    def missing(*args):
        raise FileNotFoundError("systemctl")
    monkeypatch.setattr(daemon_ctl, "_systemctl", missing)
    assert daemon_ctl.crowdsec_active() is False


def test_timers_are_read_disabled_and_only_enabled_ones_restored(monkeypatch) -> None:
    calls = _systemctl(monkeypatch, lambda a: 0 if a[-1] == "boxmunge-health.timer" else 3)
    timers = SystemdTimers()
    state = timers.state()
    assert state["boxmunge-health.timer"] is True and state["boxmunge-backup.timer"] is False
    monkeypatch.setattr(daemon_ctl, "_systemctl", lambda *a: calls.append(a) or
                        subprocess.CompletedProcess(a, 0, "", ""))
    timers.stop_all()
    timers.restore(state)
    assert calls[0][:2] == ("is-enabled", "--quiet")
    assert calls[-3][:2] == ("disable", "--now")  # survives a reboot
    assert calls[-2] == ("enable", "--now", "boxmunge-health.timer")
    assert calls[-1] == ("start", "--no-block", "boxmunge-health.service")


def test_a_failed_daemon_start_is_loud(monkeypatch) -> None:
    _systemctl(monkeypatch, lambda a: 1)
    with pytest.raises(ControlError, match="journalctl -u docker.service"):
        SystemdDaemon().start()


def test_a_failed_timer_stop_is_loud(monkeypatch) -> None:
    _systemctl(monkeypatch, lambda a: 1)
    with pytest.raises(ControlError, match="boxmunge timers"):
        SystemdTimers().stop_all()


def test_the_daemon_stop_takes_the_socket_too(monkeypatch) -> None:
    calls = _systemctl(monkeypatch, lambda a: 0)
    SystemdDaemon().stop()
    assert calls == [("stop", "docker.socket", "docker.service")]


def test_answering_asks_docker_info(monkeypatch) -> None:
    monkeypatch.setattr(daemon_ctl, "_run", lambda cmd, **kw: None)
    assert daemon_ctl.daemon_answers()

    def down(cmd, **kw):
        raise daemon_ctl.DockerError("Cannot connect to the Docker daemon")
    monkeypatch.setattr(daemon_ctl, "_run", down)
    assert not daemon_ctl.daemon_answers()


def test_the_enabled_timers_and_path_unit_are_restarted_and_a_failure_is_loud(monkeypatch) -> None:
    calls = _systemctl(monkeypatch, lambda a: 3 if a[-1] == "boxmunge-backup.timer" else 0)
    started, disabled = SystemdTimers().restart_enabled()
    assert disabled == ["boxmunge-backup.timer"]
    assert "boxmunge-jobs.path" in started and "boxmunge-backup.timer" not in started
    assert calls[-2:] == [("restart", *started),
                          ("start", "--no-block", "boxmunge-health.service")]
    _systemctl(monkeypatch, lambda a: 1 if a[0] == "restart" else 0)
    with pytest.raises(ControlError, match="systemctl restart"):
        SystemdTimers().restart_enabled()


def test_restore_does_not_replay_other_jobs_or_a_disabled_health_timer(monkeypatch):
    calls = _systemctl(monkeypatch, lambda a: 0)
    SystemdTimers().restore({"boxmunge-health.timer": False, "boxmunge-backup.timer": True})
    assert calls == [("enable", "--now", "boxmunge-backup.timer")]
    calls.clear()
    SystemdTimers().restore({"boxmunge-health.timer": False})
    assert calls == []


@pytest.mark.parametrize("operation", ["restore", "restart_enabled"])
def test_failed_health_service_queue_is_loud(monkeypatch, operation):
    _systemctl(monkeypatch, lambda a: 1 if a[0] == "start" else 0)
    with pytest.raises(ControlError, match="starting boxmunge-health.service failed"):
        if operation == "restore":
            SystemdTimers().restore({"boxmunge-health.timer": True})
        else:
            SystemdTimers().restart_enabled()


def test_apply_does_not_queue_a_disabled_health_timer(monkeypatch):
    calls = _systemctl(monkeypatch, lambda a: 3 if a[-1] == "boxmunge-health.timer" else 0)
    SystemdTimers().restart_enabled()
    assert not any(call[0] == "start" for call in calls)
