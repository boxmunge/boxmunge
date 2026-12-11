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
    monkeypatch.setattr(platform_services, "docker", lambda *args: calls.append(args))
    restart_services(paths)
    assert ("try-restart", "boxmunge-apid-worker.service", "boxmunge-apid-gate.service", "boxmunge-apid@227536.service") in calls
    assert any("--force-recreate" in call and "--build" in call for call in calls)
    assert not (paths.config / "plugins.yml").exists()


def test_inactive_gate_is_left_disabled_but_apis_are_refreshed(paths, monkeypatch):
    calls = []
    def systemctl(*args):
        calls.append(args)
        return SimpleNamespace(returncode=1 if args[0] == "is-enabled" else 0, stdout="")
    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(platform_services, "docker", lambda *a: pytest.fail("disabled gate started"))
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
