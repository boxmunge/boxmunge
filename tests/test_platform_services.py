# SPDX-License-Identifier: Apache-2.0
"""Every apply refreshes running APIs, independent of plugin registrations."""
from types import SimpleNamespace

import pytest

from boxmunge import platform_services
from boxmunge.platform_services import restart as restart_services
from boxmunge.commands import upgrade_cmd


def test_refreshes_all_loaded_numeric_instances_and_enabled_gate(paths, monkeypatch):
    calls = []
    def systemctl(*args):
        calls.append(args)
        stdout = "boxmunge-apid@227536.service loaded active running\nboxmunge-apid@1;bad.service loaded active running\n"
        return SimpleNamespace(returncode=0, stdout=stdout)
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(platform_services.gate_start, "recreate", lambda paths: calls.append(("gate recreated",)))
    restart_services(paths)
    assert ("try-restart", "boxmunge-apid-worker.service", "boxmunge-apid-gate.service", "boxmunge-apid@227536.service") in calls
    assert calls.count(("gate recreated",)) == 1
    assert not (paths.config / "plugins.yml").exists()


def test_inactive_gate_is_left_disabled_but_apis_are_refreshed(paths, monkeypatch):
    calls = []
    def systemctl(*args):
        calls.append(args)
        return SimpleNamespace(returncode=1 if args[0] == "is-enabled" else 0, stdout="")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(platform_services.gate_start, "recreate", lambda paths: pytest.fail("disabled gate started"))
    restart_services(paths)
    assert ("try-restart", "boxmunge-apid-worker.service", "boxmunge-apid-gate.service") in calls


def test_plugin_heal_failures_do_not_fail_apply_or_prevent_service_refresh(paths, monkeypatch, fake_timers):
    events = []
    def failed(*args, **kwargs):
        events.append("heal")
        assert kwargs == {"republish_ui": False}
        raise RuntimeError("plugin unavailable")
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", failed)
    monkeypatch.setattr("boxmunge.plugin_report.report", lambda *args: events.append("reported"))
    def refresh(*args, **kwargs):
        assert kwargs == {"tolerate_ui_failure": True}
        events.append("apis")
    monkeypatch.setattr(platform_services, "restart", refresh)
    assert upgrade_cmd._start_timers(paths, 6, 6) == 0
    assert events == ["heal", "reported", "apis"]
    assert fake_timers.events == ["timers restarted"]



def _fake(calls, failing=()):
    def systemctl(*args):
        calls.append(args)
        return SimpleNamespace(returncode=1 if args[0] in failing else 0, stdout="")
    return systemctl


WORKER_UP = ("is-active", "--quiet", "boxmunge-apid-worker.service")
SOCKET_UP = ("is-active", "--quiet", "boxmunge-apid-worker.socket")


def test_running_worker_is_restarted_not_started_again(paths, monkeypatch):
    calls = []
    monkeypatch.setattr(platform_services, "_systemctl", _fake(calls, failing=("is-enabled",)))
    restart_services(paths)
    assert calls.index(WORKER_UP) < next(i for i, c in enumerate(calls) if c[0] == "try-restart")
    assert not any(c[0] in ("start", "reset-failed") for c in calls)


def test_running_worker_that_cannot_restart_fails_the_apply(paths, monkeypatch):
    calls = []
    monkeypatch.setattr(platform_services, "_systemctl", _fake(calls, failing=("is-enabled", "try-restart")))
    with pytest.raises(platform_services.ControlError):
        restart_services(paths)


def test_stopped_worker_behind_active_socket_is_reset_and_started(paths, monkeypatch):
    calls = []
    def systemctl(*args):
        calls.append(args)
        return SimpleNamespace(returncode=1 if args in (WORKER_UP,) or args == ("is-enabled", "--quiet", "boxmunge-gate.service") or args[0] == "is-failed" else 0, stdout="")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    restart_services(paths)
    assert calls.index(("reset-failed", "boxmunge-apid-worker.service")) < calls.index(
        ("start", "boxmunge-apid-worker.service"))
    assert calls.index(SOCKET_UP) < calls.index(("reset-failed", "boxmunge-apid-worker.service"))


def test_stopped_worker_behind_inactive_socket_stays_stopped(paths, monkeypatch):
    calls = []
    def systemctl(*args):
        calls.append(args)
        return SimpleNamespace(returncode=1 if args[0] in ("is-active", "is-enabled", "is-failed") else 0, stdout="")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    restart_services(paths)
    assert not any(c[0] in ("start", "reset-failed") for c in calls)


def test_stopped_worker_that_cannot_start_warns_and_the_apply_carries_on(paths, monkeypatch, capsys):
    calls, warnings = [], []
    def systemctl(*args):
        calls.append(args)
        failed = args == WORKER_UP or args == ("is-enabled", "--quiet", "boxmunge-gate.service") or args[0] == "start"
        return SimpleNamespace(returncode=1 if failed else 0, stdout="")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(platform_services, "log_warning", lambda *a, **k: warnings.append(a[1]))
    restart_services(paths)
    assert warnings and "usage history" in warnings[0] and "app-admin health check" in warnings[0]
    assert "usage history" in capsys.readouterr().err
