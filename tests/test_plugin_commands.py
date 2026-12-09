# SPDX-License-Identifier: Apache-2.0
"""Operator command exit codes reflect incomplete plugin lifecycle work."""
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from boxmunge.commands import plugin_cmd


@pytest.mark.parametrize("problems", [[], ["Plugin dashboard could not be healed"]])
def test_heal_exit_status_reports_unresolved_plugins(paths, monkeypatch, capsys, problems):
    monkeypatch.setattr(plugin_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_cmd.os, "geteuid", lambda: 0)
    monkeypatch.setattr(plugin_cmd, "exclusive_lock", lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, "DockerPluginBackend", lambda *a: object())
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
