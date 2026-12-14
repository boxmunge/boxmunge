"""An unremapped box can still remove and adjust the plugins it already has."""
import os
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from boxmunge import plugin_backend
from boxmunge.commands import plugin_cmd
from boxmunge.userns.journal import FORWARD, ROLLBACK, Journal, save_journal
from boxmunge.userns.offset import NOT_REMAPPED, RemapError
from tests.userns_helpers import S, remap_box


class Manager:
    def __init__(self, paths, backend):
        Manager.backend = backend

    def remove(self, name, purge=False):
        return False


@pytest.fixture
def root(monkeypatch):
    as_root = SimpleNamespace(**{**vars(os), "geteuid": lambda: 0})
    for module in (plugin_cmd, plugin_backend):
        monkeypatch.setattr(module, "os", as_root)
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a, **kw: nullcontext())
    monkeypatch.setattr(plugin_backend, "read", lambda paths: {"auth_host": "auth.example.com"})
    monkeypatch.setattr(plugin_cmd, "PluginManager", Manager)


@pytest.mark.parametrize("journal", [None, "rolled-back"])
def test_remove_works_on_a_verified_unremapped_box(paths, root, capsys, journal):
    if journal:
        save_journal(paths, Journal(ROLLBACK, journal, S))
    plugin_cmd.run(["remove", "dashboard"], paths)
    assert Manager.backend.offset == 0
    assert "this box is not remapped" in capsys.readouterr().out


@pytest.mark.parametrize("journal", [None, "rolled-back"])
def test_access_works_unremapped_without_a_runtime_backend(paths, root, monkeypatch, journal):
    from boxmunge import plugin_policy
    from boxmunge.plugin_access import BoxConsent
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    monkeypatch.setattr("boxmunge.commands.confirm.confirm", lambda *a, **kw: True)
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: pytest.fail("access needs no Docker backend"))
    if journal:
        save_journal(paths, Journal(ROLLBACK, journal, S))
    plugin_cmd.run(["access", "add", "dashboard", "--project", "shop", "--level", "observe"], paths)
    assert BoxConsent.load(paths).entries["shop"]["dashboard"].tier == "observe"


def test_install_and_heal_are_still_refused_unremapped(paths, root):
    with pytest.raises(RemapError, match="not remapped"):
        plugin_cmd.run(["install", "ghcr.io/example/dashboard", "--version", "1.0.0",
                        "--publisher-issuer", "https://issuer.example.com",
                        "--publisher-subject", "publisher"], paths)
    with pytest.raises(RemapError, match=NOT_REMAPPED[:30]):
        plugin_cmd.run(["heal"], paths)


def test_cleanup_refuses_when_the_remap_sources_disagree(paths, root, monkeypatch):
    remap_box(paths, monkeypatch)
    from boxmunge.userns import offset
    from tests.userns_helpers import UNREMAPPED_INFO
    monkeypatch.setattr(offset, "docker_info", lambda: dict(UNREMAPPED_INFO))
    with pytest.raises(RemapError, match="inconsistent"):
        plugin_cmd.run(["remove", "dashboard"], paths)


def test_cleanup_refuses_during_an_applied_migration_that_disagrees(paths, root):
    save_journal(paths, Journal(FORWARD, "applied", S))
    with pytest.raises(RemapError):
        plugin_cmd.run(["remove", "dashboard"], paths)


def test_remapped_box_removes_with_its_offset(paths, root, monkeypatch, capsys):
    remap_box(paths, monkeypatch)
    save_journal(paths, Journal(FORWARD, "committed", S))
    plugin_cmd.run(["remove", "dashboard"], paths)
    assert Manager.backend.offset == S
    assert "not remapped" not in capsys.readouterr().out


def test_ui_teardown_works_on_an_unremapped_box(paths, monkeypatch):
    from boxmunge import ui_teardown
    from boxmunge.userns.offset import remap_offset
    assert remap_offset(paths) == 0
    monkeypatch.setattr(ui_teardown, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    monkeypatch.setattr(ui_teardown, "installed", lambda paths: {})
    monkeypatch.setattr(ui_teardown, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    paths.audit_log.touch()
    (paths.config / "ui.json").write_text("synthetic")
    ui_teardown.teardown(paths)
    assert not (paths.config / "ui.json").exists()
