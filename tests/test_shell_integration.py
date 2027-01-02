"""Integration tests for the restricted shell."""

import os
import pytest
from unittest.mock import patch, MagicMock

from boxmunge.shell import main, run_command, ALLOWED_COMMANDS

pytestmark = pytest.mark.usefixtures("owner_session")


@patch.dict(os.environ)  # main() narrows the process environment
class TestShellMain:
    @patch("boxmunge.shell.dispatch_command")
    def test_main_reads_dash_c(self, mock_dispatch: MagicMock) -> None:
        """Login shell is called with -c 'command string'."""
        with patch("sys.argv", ["boxmunge-shell", "-c", "status"]):
            main()
        mock_dispatch.assert_called_once_with("status", [])

    @patch("boxmunge.shell.dispatch_command")
    def test_main_reads_ssh_original_command(self, mock_dispatch: MagicMock) -> None:
        """ForceCommand mode uses SSH_ORIGINAL_COMMAND."""
        with patch("sys.argv", ["boxmunge-shell"]):
            with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": "prod-deploy myapp"}):
                main()
        mock_dispatch.assert_called_once_with("prod-deploy", ["myapp"])

    @patch("boxmunge.shell.interactive_loop")
    def test_main_no_command_starts_interactive(self, mock_loop: MagicMock) -> None:
        with patch("sys.argv", ["boxmunge-shell"]):
            with patch.dict(os.environ, {"SSH_ORIGINAL_COMMAND": ""}):
                main()
        mock_loop.assert_called_once()


class TestAllCommandsDispatch:
    """Verify every allowed command dispatches to boxmunge."""

    @patch("boxmunge.shell.subprocess.run")
    @pytest.mark.parametrize("command", sorted(ALLOWED_COMMANDS))
    def test_allowed_command_dispatches(self, mock_run: MagicMock,
                                        command: str) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        if command == "help":  # in-process: it knows which commands this shell refuses
            assert run_command(command, ["doctor"]) == 0
            mock_run.assert_not_called()
            return
        # docker-patch runs only as --status or --now here (bare is its timer's run).
        args = ["--status"] if command == "docker-patch" else []
        result = run_command(command, args)
        # `upgrade` is special-cased: routed through the root-context shim
        # via sudo so it can stash root-owned config and swap the venv.
        if command == "upgrade":
            mock_run.assert_called_once_with(
                ["sudo", "-n", "/opt/boxmunge/bin/boxmunge-upgrade", "auto"]
            )
        else:
            mock_run.assert_called_once_with(["boxmunge-server", command, *args])
        assert result == 0

    @pytest.mark.parametrize("command", [
        "bash", "sh", "zsh", "fish",
        "ls", "cat", "rm", "mv", "cp", "mkdir",
        "vi", "vim", "nano", "emacs",
        "python", "python3", "node", "ruby",
        "docker", "docker-compose",
        "curl", "wget", "nc", "ssh",
        "apt", "apt-get", "pip",
        "sudo", "su",
        "chmod", "chown", "chgrp",
    ])
    def test_dangerous_command_rejected(self, command: str) -> None:
        assert run_command(command, []) == 1


class TestBackupKeyInTheDeployShell:
    """Only the read-only forms of backup-key reach boxmunge-server."""

    @patch("boxmunge.shell.subprocess.run")
    @pytest.mark.parametrize("args", [["show"], ["show", "--json"], [], ["--help"]])
    def test_read_only_forms_dispatch(self, mock_run: MagicMock, args: list[str]) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        assert run_command("backup-key", args) == 0
        mock_run.assert_called_once_with(["boxmunge-server", "backup-key", *args])

    @patch("boxmunge.shell.subprocess.run")
    @pytest.mark.parametrize("args", [
        ["rotate"], ["rotate", "--distrust-old"], ["--rotate"], ["x", "rotate"], ["ROTATE"],
        ["rotate=1"], ["--", "rotate"], ["--json", "show"], ["list"],
    ])
    def test_every_other_form_is_refused(self, mock_run: MagicMock, args: list[str],
                                         capsys) -> None:
        assert run_command("backup-key", args) == 1
        mock_run.assert_not_called()
        assert "sudo boxmunge-server backup-key rotate" in capsys.readouterr().err
