# SPDX-License-Identifier: Apache-2.0
"""Operator command exit codes reflect incomplete plugin lifecycle work."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from boxmunge.commands import plugin_cmd
from tests.test_plugin_lifecycle import install, manager as manager_fixture
from tests.test_ui_enable import box  # noqa: F401 (pytest fixture, requested by name)

manager = manager_fixture


@pytest.mark.parametrize("problems", [[], ["Plugin dashboard could not be healed"]])
def test_heal_exit_status_reports_unresolved_plugins(paths, monkeypatch, capsys, problems):
    monkeypatch.setattr(plugin_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: SimpleNamespace(offset=1048576))
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a: SimpleNamespace(heal=lambda: problems))
    if problems:
        with pytest.raises(SystemExit) as exc:
            plugin_cmd.cmd_plugin(["heal"])
        assert exc.value.code == 1
        output = capsys.readouterr()
        assert "need attention" in output.err and "are restored" not in output.out
    else:
        plugin_cmd.cmd_plugin(["heal"])
        assert "are restored" in capsys.readouterr().out


@pytest.mark.parametrize("purge,purged", [(False, False), (True, False), (True, True)])
def test_remove_reports_whether_a_registered_volume_was_purged(paths, monkeypatch, capsys, purge, purged):
    observed = []
    def remove(name, **kwargs):
        observed.append((name, kwargs))
        return purged
    monkeypatch.setattr(plugin_cmd, "os", SimpleNamespace(**{**vars(plugin_cmd.os), "geteuid": lambda: 0}))
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: SimpleNamespace(offset=1048576))
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a: SimpleNamespace(remove=remove))
    plugin_cmd.run(["remove", "dashboard", *(["--purge"] if purge else [])], paths)
    assert observed == [("dashboard", {"purge": purge})]
    output = capsys.readouterr().out
    if purged:
        assert "volume boxmunge-plugin-dashboard-data was purged" in output
    elif purge:
        assert "No /data volume was registered" in output
        assert "volume boxmunge-plugin-dashboard-data was purged" not in output
    else:
        assert "docker volume rm boxmunge-plugin-dashboard-data" in output
        assert "was purged" not in output


def test_remove_accepts_yes_like_install(paths, monkeypatch, capsys):
    monkeypatch.setattr(plugin_cmd, "os", SimpleNamespace(**{**vars(plugin_cmd.os), "geteuid": lambda: 0}))
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a, **kw: SimpleNamespace(offset=1048576))
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda *a: SimpleNamespace(remove=lambda name, **kw: False))
    plugin_cmd.run(["remove", "dashboard", "--yes"], paths)
    assert "Plugin removed." in capsys.readouterr().out


@pytest.mark.parametrize("has_volume,purge,expected", [(False, False, False), (False, True, False),
                                                        (True, False, False), (True, True, True)])
def test_remove_returns_registered_data_purge_result(manager, has_volume, purge, expected):
    install(manager)
    if not has_volume:
        entries = manager.store.entries()
        entries["dashboard"].pop("data_limit_bytes")
        manager.store.write(entries)
    manager.backend.remove = lambda *a, **kw: None
    assert manager.remove("dashboard", purge=purge) is expected
    assert manager.store.entries() == {}


@pytest.mark.parametrize("answer", ["no-terminal", "declined", "yes"])
def test_registry_install_sets_auth_host_without_a_grant_prompt(box, monkeypatch, capsys, answer):  # noqa: F811
    import os
    import sys
    from boxmunge.commands import confirm
    from boxmunge.plugin_lifecycle import PluginManager
    from boxmunge.plugin_store import PluginStore
    from tests.test_plugin_lifecycle import Backend
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    from boxmunge.commands.confirm import confirm as REAL_CONFIRM
    monkeypatch.setattr(plugin_cmd, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    monkeypatch.setattr(plugin_cmd, "root_lock", lambda *a: nullcontext())
    seen = {}
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda p, **kw: seen.update(kw) or Backend())
    monkeypatch.setattr(plugin_cmd, "PluginManager", lambda p, b: PluginManager(
        p, b, store=PluginStore(p, owner=os.getuid())))
    monkeypatch.setattr("boxmunge.plugin_publisher.for_version", lambda identity, version: identity)
    monkeypatch.setattr("boxmunge.plugin_lifecycle.for_version", lambda identity, version: identity)
    monkeypatch.setattr(confirm, "confirm", REAL_CONFIRM)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: answer != "no-terminal"))
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    args = ["install", "registry.example.com/plugins/dashboard", "--version", "1.2.3",
            "--publisher-issuer", "https://issuer.example.com", "--publisher-subject", "^publisher$",
            "--auth-host", "auth.example.com"] + (["--yes"] if answer == "yes" else [])
    plugin_cmd.run(args, box)
    assert (box.config / "ui.json").exists()
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["grant"] == {"dashboard": "observe"}
    assert seen == {"auth_host": "auth.example.com"}
