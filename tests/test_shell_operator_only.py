# SPDX-License-Identifier: Apache-2.0
"""The deploy shell says plainly which commands are operator-only."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from boxmunge.commands.usage import USAGE
from boxmunge.shell import (
    ALLOWED_COMMANDS, NOT_OPERATOR_COMMANDS, OPERATOR_ONLY_COMMANDS, run_command,
)

pytestmark = pytest.mark.usefixtures("owner_session")


def test_every_usage_key_is_allowed_operator_only_or_excluded() -> None:
    classified = ALLOWED_COMMANDS | OPERATOR_ONLY_COMMANDS | NOT_OPERATOR_COMMANDS
    assert not set(USAGE) - classified
    assert not NOT_OPERATOR_COMMANDS - set(USAGE), "stale exclusion"
    assert not OPERATOR_ONLY_COMMANDS & ALLOWED_COMMANDS
    assert "project-forget" in OPERATOR_ONLY_COMMANDS


@patch("boxmunge.shell.subprocess.run")
def test_operator_only_command_is_refused_with_its_root_form(
    mock_run: MagicMock, capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_command("project-forget", ["dcp notifier"]) == 1
    assert ("ERROR: project-forget is operator-only: run it on the box as root: "
            "sudo boxmunge-server project-forget 'dcp notifier'") in capsys.readouterr().err
    mock_run.assert_not_called()


def test_unknown_command_keeps_its_message(capsys: pytest.CaptureFixture[str]) -> None:
    assert run_command("no-such-thing", []) == 1
    assert "Unknown command 'no-such-thing'" in capsys.readouterr().err


def test_shell_help_for_operator_only_command_leads_with_the_note(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_command("help", ["project-forget"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Operator-only: not available in this shell; "
                          "run as root with sudo boxmunge-server.\n")
    assert USAGE["project-forget"] in out


def test_shell_help_for_allowed_command_has_no_note(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert run_command("help", ["doctor"]) == 0
    assert "Operator-only" not in capsys.readouterr().out


def test_shell_help_overview_uses_the_root_heading(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("boxmunge.commands.help._resolve_hostname", return_value="h"):
        assert run_command("help", []) == 0
    out = capsys.readouterr().out
    assert "\nOperator-only (run as root):\n" in out
    assert "not in the deploy shell" not in out


def test_root_help_is_unchanged(capsys: pytest.CaptureFixture[str]) -> None:
    from boxmunge.commands.help import cmd_help
    with patch("boxmunge.commands.help._resolve_hostname", return_value="h"):
        with pytest.raises(SystemExit):
            cmd_help([])
    out = capsys.readouterr().out
    assert "Operator only (as root, not in the deploy shell):" in out
    cmd_help_args = ["project-forget"]
    with pytest.raises(SystemExit):
        cmd_help(cmd_help_args)
    assert not capsys.readouterr().out.startswith("Operator-only")
