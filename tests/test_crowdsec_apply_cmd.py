# SPDX-License-Identifier: Apache-2.0
"""_crowdsec-apply: root-only wrapper over crowdsec_policy.apply."""
from __future__ import annotations

import pytest

from boxmunge.commands import crowdsec_apply_cmd as cmd
from boxmunge.crowdsec_policy import CrowdsecPolicyError


@pytest.fixture
def root(monkeypatch):
    monkeypatch.setattr(cmd, "running_as_root", lambda: True)
    monkeypatch.setattr(cmd, "BoxPaths", lambda: object())
    logged: list[tuple] = []
    monkeypatch.setattr(cmd, "log_error", lambda *a: logged.append(("error", *a[:2])))
    monkeypatch.setattr(cmd, "log_operation", lambda *a: logged.append(("op", *a[:2])))
    return logged


def test_refuses_non_root(monkeypatch, capsys):
    monkeypatch.setattr(cmd, "running_as_root", lambda: False)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_crowdsec_apply([])
    assert e.value.code == 1
    assert "sudo boxmunge-server _crowdsec-apply" in capsys.readouterr().err


def test_policy_error_exits_1_and_logs(root, monkeypatch, capsys):
    def boom(paths):
        raise CrowdsecPolicyError("bad allowlist")
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", boom)
    with pytest.raises(SystemExit) as e:
        cmd.cmd_crowdsec_apply([])
    assert e.value.code == 1
    assert "bad allowlist" in capsys.readouterr().err
    assert root == [("error", "crowdsec-policy", "bad allowlist")]


def test_changed_is_reported_and_logged(root, monkeypatch, capsys):
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", lambda paths: ["allowlist", "profile"])
    cmd.cmd_crowdsec_apply([])
    out = capsys.readouterr().out
    assert "allowlist and profile" in out
    assert root == [("op", "crowdsec-policy", out.strip())]


def test_unchanged_message(root, monkeypatch, capsys):
    monkeypatch.setattr(cmd.crowdsec_policy, "apply", lambda paths: [])
    cmd.cmd_crowdsec_apply([])
    assert capsys.readouterr().out.strip() == "CrowdSec policy already applied."
    assert root == []


def test_registered_and_listed():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.help import HELP_TEXT
    from boxmunge.commands.usage import USAGE
    assert COMMANDS["_crowdsec-apply"] is cmd.cmd_crowdsec_apply
    assert "_crowdsec-apply" in HELP_TEXT
    assert "_crowdsec-apply" in USAGE
