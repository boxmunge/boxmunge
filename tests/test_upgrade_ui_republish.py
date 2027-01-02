# SPDX-License-Identifier: Apache-2.0
"""A UI publication problem never rolls back a platform upgrade."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from boxmunge import platform_services, plugin_host
from boxmunge.commands import plugin_cmd, upgrade_cmd
from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
from boxmunge.docker import DockerError
from boxmunge.platform_services import restart as restart_services
from boxmunge.state import StateError
from boxmunge.upgrade_exclusions import Exclusions
from tests.test_plugin_lifecycle import manager  # noqa: F401 (fixture)


@pytest.mark.parametrize("mode", ["full", "apply"])
@pytest.mark.parametrize("failure", [ValueError, OSError, DockerError, StateError, RuntimeError])
def test_republish_failure_completes_upgrade_but_fails_explicit_heal(
        paths, monkeypatch, capsys, fake_timers, manager, mode, failure):  # noqa: F811
    events, logged, alerts = [], [], []
    manager.store.initialize()

    def broken(*args, **kwargs):
        raise failure("UI publication failed")

    monkeypatch.setattr(plugin_host, "republish_ui_sites", broken)
    monkeypatch.setattr("boxmunge.log.log_error", lambda *a: logged.append(a))
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **kw: alerts.append(a))
    monkeypatch.setattr(upgrade_cmd, "create_stash", lambda p: SimpleNamespace(path=p.root / "stash"))
    monkeypatch.setattr("boxmunge.access.migration.upgrade_access", lambda *a: None)
    monkeypatch.setattr(upgrade_cmd, "_migrate_regenerate_reload", lambda *a: (
        ManifestMigration(), Regeneration(), Exclusions()))
    monkeypatch.setattr(upgrade_cmd, "_restart", lambda *a: Restart())
    monkeypatch.setattr(upgrade_cmd, "prune_stashes", lambda *a, **kw: None)
    monkeypatch.setattr(upgrade_cmd, "run_health", lambda *a: 0)
    monkeypatch.setattr(upgrade_cmd, "_finish", lambda *a: events.append("finished") or 0)
    monkeypatch.setattr(upgrade_cmd, "_adopt_snapshots", lambda *a: None)
    monkeypatch.setattr(upgrade_cmd, "_apply_log_bounds", lambda *a: None)
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    monkeypatch.setattr(platform_services, "restart", restart_services)
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    monkeypatch.setattr(platform_services.gate_start, "recreate", lambda paths: events.append("services"))
    if mode == "full":
        assert upgrade_cmd._run_full(paths, "0.12.8", "0.13.0", True) == 0
        assert events == ["finished"]
    else:
        assert upgrade_cmd._run_apply(paths, "0.12.8", "0.13.0") == 0
        assert events == ["finished", "services"]
        assert fake_timers.events == ["timers restarted"]
    error = capsys.readouterr().err
    assert "WARNING:" in error and "UI publication failed" in error
    assert "sudo boxmunge-server plugin heal" in error
    assert "fix" in error.lower() and "upgrade continues" in error
    assert logged and logged[0][0] == "plugin-heal"
    assert "sudo boxmunge-server plugin heal" in logged[0][1]
    assert alerts

    monkeypatch.setattr(plugin_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a: manager.backend)
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a: manager)
    with pytest.raises(SystemExit) as raised:
        plugin_cmd.cmd_plugin(["heal"])
    assert raised.value.code == 1
    assert "UI publication failed" in capsys.readouterr().err
