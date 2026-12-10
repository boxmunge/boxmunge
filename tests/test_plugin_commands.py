# SPDX-License-Identifier: Apache-2.0
"""Operator command exit codes reflect incomplete plugin lifecycle work."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from boxmunge.commands import plugin_cmd
from tests.test_plugin_lifecycle import install, manager as manager_fixture

manager = manager_fixture


@pytest.mark.parametrize("problems", [[], ["Plugin dashboard could not be healed"]])
def test_heal_exit_status_reports_unresolved_plugins(paths, monkeypatch, capsys, problems):
    monkeypatch.setattr(plugin_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "exclusive_lock", lambda *a: nullcontext())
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
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "exclusive_lock", lambda *a: nullcontext())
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
