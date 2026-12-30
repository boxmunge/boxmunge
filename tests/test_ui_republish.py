# SPDX-License-Identifier: Apache-2.0
"""UI sites refresh independently of plugin provisioning."""
import os
import fcntl
from types import SimpleNamespace

import pytest

from boxmunge import platform_services, plugin_host, ui_config, ui_sites
from boxmunge.api import ui_keys
from boxmunge.commands import upgrade_cmd
from boxmunge.commands.upgrade_steps import ManifestMigration, Regeneration, Restart
from boxmunge.lock_file import LockFile
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_store import PluginStore
from boxmunge.platform_services import restart as restart_services
from boxmunge.ui_caddy import generate
from boxmunge.upgrade_exclusions import Exclusions
from tests.test_plugin_lifecycle import Backend, install
from tests.test_ui_sites import box  # noqa: F401
from tests.userns_helpers import ready_box


@pytest.fixture
def configured(paths, monkeypatch, box):  # noqa: F811 (fixture)
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    manager = PluginManager(paths, Backend(), store=PluginStore(paths, owner=os.getuid()))
    install(manager)
    (paths.config / "ui.json").write_text('{"version":1,"auth_host":"auth.example.com"}')
    key = paths.config / "ui-proxy.key"
    key.write_bytes(b"a" * 32)
    key.chmod(0o600)
    read, key_bytes = ui_config.read, ui_keys.key_bytes
    monkeypatch.setattr(ui_config, "read", lambda p: read(p, owner=os.getuid()))
    monkeypatch.setattr(plugin_host, "key_bytes", lambda p, **kw: key_bytes(p, owner=os.getuid(), **kw))
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    monkeypatch.setattr(platform_services.gate_start, "recreate", lambda paths: None)
    monkeypatch.setattr(platform_services, "restart", restart_services)
    monkeypatch.setattr("boxmunge.plugin_store.PluginStore", lambda p: manager.store)
    expected = generate("auth.example.com", {"ui.example.com": "dashboard"}, (b"a" * 32).hex(), {})
    stale = expected.replace(" /tokens.css", "").replace(" /fonts.css", "").replace(" /appearance.js", "")
    assert stale != expected
    ui_sites.site(paths).write_text(stale)
    return manager, expected


@pytest.mark.parametrize("step", ["upgrade", "full-upgrade", "heal"])
def test_current_sites_are_published_without_activation_and_repeat_reloads(
        paths, monkeypatch, box, configured, fake_timers, step):  # noqa: F811 (fixture)
    manager, expected = configured
    if step == "upgrade":
        # The service step must work even when plugin repair cannot activate.
        monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
        run = lambda: upgrade_cmd._start_timers(paths, 6, 6)
    elif step == "full-upgrade":
        monkeypatch.setattr(upgrade_cmd, "create_stash", lambda p: SimpleNamespace(path=p.root / "stash"))
        monkeypatch.setattr(upgrade_cmd, "_migrate_regenerate_reload", lambda *a: (
            ManifestMigration(), Regeneration(), Exclusions()))
        monkeypatch.setattr(upgrade_cmd, "_restart", lambda *a: Restart())
        monkeypatch.setattr(upgrade_cmd, "prune_stashes", lambda *a, **kw: None)
        monkeypatch.setattr(upgrade_cmd, "run_health", lambda *a: 0)
        monkeypatch.setattr(upgrade_cmd, "_finish", lambda *a: 0)
        monkeypatch.setattr(upgrade_cmd, "_adopt_snapshots", lambda *a: None)
        run = lambda: upgrade_cmd._run_full(paths, "0.12.8", "0.13.0", True)
    else:
        # Isolate publishing from activate(), which normally also publishes.
        run = manager.heal
    result = run()
    assert result == ([] if step == "heal" else 0)
    assert ui_sites.site(paths).read_text() == expected
    assert len(box.seen) == 1
    before = ui_sites.site(paths).stat()
    run()
    after = ui_sites.site(paths).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert len(box.seen) == 2


def test_republish_holds_caddy_lock_and_keeps_inactive_hosts_held(paths, box, configured):  # noqa: F811 (fixture)
    manager, _ = configured
    entries = manager.store.entries()
    for phase in ("failed", "removing", "installing"):
        entries[phase] = {"phase": phase, "host": f"{phase}.example.com"}
    def locked():
        with LockFile(paths.state / ".caddy.lock") as contender:
            assert not contender.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB)
    box.then = locked
    plugin_host.republish_ui_sites(paths, entries)
    content = ui_sites.site(paths).read_text()
    for phase in ("failed", "removing", "installing"):
        assert f'{phase}.example.com {{' in content
    assert content.count('respond "This dashboard is unavailable:') == 3


def test_ui_sites_with_no_plugins_are_still_refreshed(paths, box, configured):  # noqa: F811 (fixture)
    manager, _ = configured
    manager.store.write({})
    plugin_host.republish_ui_sites(paths)
    content = ui_sites.site(paths).read_text()
    assert "/appearance.js" in content and "auth.example.com {" in content
    assert "ui.example.com {" not in content


def test_rejected_sites_are_restored_and_failure_is_reported(
        paths, monkeypatch, box, configured, fake_timers, capsys):  # noqa: F811 (fixture)
    manager, _ = configured
    before = ui_sites.site(paths).read_text()
    box.accept = False
    monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda *a, **kw: None)
    assert upgrade_cmd._start_timers(paths, 6, 6) == 0
    error = capsys.readouterr().err
    assert "WARNING:" in error and "sudo boxmunge-server plugin heal" in error
    assert fake_timers.events == ["timers restarted"]
    assert any("UI sites could not be republished" in problem for problem in manager.heal())
    assert ui_sites.site(paths).read_text() == before


def test_missing_proxy_token_fails_instead_of_replacing_identity(paths, configured):
    manager, _ = configured
    (paths.config / "ui-proxy.key").unlink()
    assert any("Cannot read UI key" in problem for problem in manager.heal())
    assert not (paths.config / "ui-proxy.key").exists()


def test_setup_without_an_enabled_ui_does_not_need_a_proxy_token(paths, box, configured):  # noqa: F811 (fixture)
    manager, _ = configured
    manager.store.write({})
    (paths.config / "ui-proxy.key").unlink()
    ui_sites.site(paths).unlink()
    plugin_host.republish_ui_sites(paths)
    assert box.seen == []


def test_identical_publish_reloads_without_replacing(paths, box):  # noqa: F811 (fixture)
    ui_sites.publish(paths, "auth.example.com {\n}\n")
    before = ui_sites.site(paths).stat()
    ui_sites.publish(paths, "auth.example.com {\n}\n")
    after = ui_sites.site(paths).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert len(box.seen) == 2


def test_publish_interrupted_before_reload_reloads_on_next_attempt(paths, box, monkeypatch):  # noqa: F811 (fixture)
    def interrupted(*args, **kwargs):
        raise RuntimeError("process stopped before reload")

    monkeypatch.setattr(ui_sites, "caddy_reload_locked", interrupted)
    with pytest.raises(RuntimeError, match="process stopped before reload"):
        ui_sites.publish(paths, "auth.example.com {\n}\n")
    before = ui_sites.site(paths).stat()
    assert box.seen == []
    monkeypatch.setattr(ui_sites, "caddy_reload_locked", box)
    ui_sites.publish(paths, "auth.example.com {\n}\n")
    after = ui_sites.site(paths).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert box.seen == [{"new": "auth.example.com {\n}\n"}]


@pytest.mark.parametrize("step", ["upgrade", "heal"])
def test_healthy_activation_and_explicit_republish_each_reload(
        paths, monkeypatch, box, configured, step):  # noqa: F811 (fixture)
    manager, expected = configured
    (paths.caddy / "compose.yml").write_text("services:\n  caddy: {}\n")
    reader = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda p: reader(p, owner=os.getuid()))
    monkeypatch.setattr(plugin_host, "docker", lambda *a: b"{}")
    manager.backend.activate = lambda name, entry, entries: plugin_host.ingress(
        paths, "auth.example.com", entries, (b"a" * 32).hex())
    if step == "upgrade":
        monkeypatch.setattr("boxmunge.plugin_store.heal_installed", lambda p, **kw: manager.heal(**kw))
        run = lambda: upgrade_cmd._start_timers(paths, 6, 6)
    else:
        run = manager.heal
    assert run() == ([] if step == "heal" else 0)
    assert ui_sites.site(paths).read_text() == expected
    assert len(box.seen) == 2
    before = ui_sites.site(paths).stat()
    run()
    after = ui_sites.site(paths).stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert len(box.seen) == 4
