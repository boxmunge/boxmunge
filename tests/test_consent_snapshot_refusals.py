# SPDX-License-Identifier: Apache-2.0
"""The consent helper refuses in one plain line, never a traceback."""
import os

import pytest

from boxmunge import plugin_policy
from boxmunge.commands import plugin_consent_cmd


@pytest.fixture(autouse=True)
def box(monkeypatch, paths):
    monkeypatch.setattr(plugin_consent_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    paths.audit_log.touch(exist_ok=True)


def test_unregistered_project_is_one_line_refusal(paths, capsys):
    with pytest.raises(SystemExit) as stop:
        plugin_consent_cmd.cmd_plugin_consent(["publish", "ghost"])
    err = capsys.readouterr().err
    assert stop.value.code == 1
    assert "ghost" in err and "not registered" in err and "check the project name" in err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1


def test_without_root_names_the_sudo_remedy(monkeypatch, capsys):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    with pytest.raises(SystemExit) as stop:
        plugin_consent_cmd.cmd_plugin_consent(["publish", "shop"])
    err = capsys.readouterr().err
    assert stop.value.code == 1
    assert "require root" in err and "sudo" in err and "boxmunge-consent-snapshot publish shop" in err
    assert "Traceback" not in err and len(err.strip().splitlines()) == 1
