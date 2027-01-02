"""Tests for the restricted boxmunge shell."""

from __future__ import annotations

import pytest
from unittest.mock import patch, MagicMock

from boxmunge.shell import parse_shell_command, run_command, dispatch_command, ALLOWED_COMMANDS

pytestmark = pytest.mark.usefixtures("owner_session")


class TestParseShellCommand:
    def test_simple_command(self) -> None:
        cmd, args = parse_shell_command("status")
        assert cmd == "status"
        assert args == []

    def test_command_with_args(self) -> None:
        cmd, args = parse_shell_command("prod-deploy myapp")
        assert cmd == "prod-deploy"
        assert args == ["myapp"]

    def test_command_with_flags(self) -> None:
        cmd, args = parse_shell_command("prod-deploy myapp --dry-run")
        assert cmd == "prod-deploy"
        assert args == ["myapp", "--dry-run"]

    def test_help_command(self) -> None:
        cmd, args = parse_shell_command("help")
        assert cmd == "help"
        assert args == []

    def test_empty_command(self) -> None:
        cmd, args = parse_shell_command("")
        assert cmd == ""
        assert args == []

    def test_whitespace_only(self) -> None:
        cmd, args = parse_shell_command("   ")
        assert cmd == ""
        assert args == []

    def test_secrets_with_value(self) -> None:
        cmd, args = parse_shell_command('secrets set myapp DB_URL="postgres://x"')
        assert cmd == "secrets"
        assert "set" in args

    def test_detects_scp_sink(self) -> None:
        cmd, args = parse_shell_command("scp -t /some/path")
        assert cmd == "scp"
        assert args == ["-t", "/some/path"]

    def test_detects_scp_source(self) -> None:
        cmd, args = parse_shell_command("scp -f /some/path")
        assert cmd == "scp"
        assert args == ["-f", "/some/path"]


class TestParseErrors:
    """A-12: an unparseable command is rejected, never re-split naively."""

    @pytest.mark.parametrize("line", [
        "secrets set myapp 'KEY=unterminated",
        'prod-deploy "myapp',
        "stage myapp \\",
    ])
    def test_unbalanced_quoting_raises(self, line: str) -> None:
        with pytest.raises(ValueError):
            parse_shell_command(line)

    @patch.dict("os.environ")  # main() narrows the process environment
    @patch("boxmunge.shell.subprocess.run")
    def test_main_rejects_unparseable_command(
        self, mock_run: MagicMock, capsys: pytest.CaptureFixture[str],
    ) -> None:
        from boxmunge.shell import main
        with patch("sys.argv", ["boxmunge-shell", "-c", "secrets set myapp 'K=v"]):
            with pytest.raises(SystemExit) as exc:
                main()
        assert exc.value.code == 2
        mock_run.assert_not_called()
        assert "ERROR: cannot parse command" in capsys.readouterr().err

    @patch("boxmunge.shell.subprocess.run")
    def test_interactive_loop_reports_and_continues(
        self, mock_run: MagicMock, capsys: pytest.CaptureFixture[str],
    ) -> None:
        from boxmunge.shell import interactive_loop
        with patch("builtins.input", side_effect=['stage "myapp', EOFError]), \
             patch("boxmunge.shell._shell_banner", return_value="banner"):
            interactive_loop()
        mock_run.assert_not_called()
        assert "ERROR: cannot parse command" in capsys.readouterr().err


class TestAllowedCommands:
    def test_known_commands_are_allowed(self) -> None:
        for cmd in ["help", "status", "version", "prod-deploy", "stage", "promote",
                     "unstage", "inbox", "secrets", "security", "check", "log", "logs",
                     "agent-help", "doctor", "project-add", "project-list",
                     "project-delete", "plugin-layouts"]:
            assert cmd in ALLOWED_COMMANDS, f"{cmd} not in ALLOWED_COMMANDS"

    def test_dropped_commands_not_allowed(self) -> None:
        for cmd in ["list-projects", "remove-project", "project-remove",
                     "add-project"]:
            assert cmd not in ALLOWED_COMMANDS, f"{cmd} should not be allowed"

    @pytest.mark.parametrize("args", [
        ["skip-cooldown", "myapp", "--reason", "x"],
        ["accept-drift", "myapp", "db", "--reason", "x"],
        ["--json", "skip-cooldown", "myapp"],
        ["--reason", "x", "accept-drift", "myapp"],
        ["--digest", "sha256:" + "a" * 64, "skip-cooldown", "myapp", "db"],
        ["myapp", "--host"],
        ["pin", "myapp", "db", "--reason", "x", "--host"],
        ["--host=1"],
        ["approve", "myapp", "--host", "--reason", "x"],
    ])
    def test_shell_refuses_skip_cooldown_and_accept_drift_and_host(self, args) -> None:
        from boxmunge.shell import operator_only_reason
        reason = operator_only_reason("supply-chain", args)
        assert reason is not None and "operator-only" in reason

    @pytest.mark.parametrize("args", [
        [], ["myapp"], ["--json"], ["myapp", "--json"],
        ["approve", "myapp"], ["approve", "myapp", "db"],
        ["pin", "myapp", "db", "--reason", "skip-cooldown"],
        ["unpin", "myapp", "db"],
        ["pin", "myapp", "db", "--reason", "--hostname moved"],
        ["pin", "myapp", "db", "--reason", "--host"],
    ])
    def test_shell_allows_views_approve_pin_unpin(self, args) -> None:
        from boxmunge.shell import operator_only_reason
        assert "supply-chain" in ALLOWED_COMMANDS
        assert operator_only_reason("supply-chain", args) is None

    @pytest.mark.parametrize("args,allowed", [
        (["show"], True), (["show", "--json"], True), (["--help"], True),
        ([], True),   # the command itself gives the usage error
        (["rotate"], False), (["rotate", "--distrust-old"], False),
        (["--json", "rotate"], False), (["--distrust-old", "rotate"], False),
        (["--rotate"], False), (["x", "rotate"], False), (["ROTATE"], False),
        (["rotate=1"], False), (["--", "rotate"], False), (["list"], False),
        (["--json", "show"], False),
    ])
    def test_shell_allows_backup_key_show_only(self, args, allowed) -> None:
        from boxmunge.shell import operator_only_reason
        assert "backup-key" in ALLOWED_COMMANDS
        reason = operator_only_reason("backup-key", args)
        assert (reason is None) == allowed
        assert allowed or "sudo boxmunge-server backup-key rotate" in reason

    def test_shell_allows_job_and_jobs(self) -> None:
        assert {"job", "jobs"} <= ALLOWED_COMMANDS

    def test_shell_allows_upgrade_howto_and_upgrade_check(self) -> None:
        assert {"upgrade-howto", "upgrade-check"} <= ALLOWED_COMMANDS

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_howto_and_check_run_as_deploy_not_through_sudo(
            self, mock_run: MagicMock) -> None:
        """They reach the shim themselves, for its check and guide verbs only."""
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade-check", ["--version", "0.12.0", "--json"])
        mock_run.assert_called_once_with(
            ["boxmunge-server", "upgrade-check", "--version", "0.12.0", "--json"])

    def test_auto_update_is_root_only(self) -> None:
        """It takes upgrade.lock in root-only upgrade-root/, so from the deploy
        shell it could only ever fail (after writing state as deploy)."""
        assert "auto-update" not in ALLOWED_COMMANDS

    def test_shell_commands_not_allowed(self) -> None:
        for cmd in ["bash", "sh", "ls", "cat", "cd", "vi", "rm",
                     "python", "python3", "curl", "wget", "docker"]:
            assert cmd not in ALLOWED_COMMANDS, f"{cmd} should not be allowed"

    def test_every_cli_command_has_an_allowlist_decision(self) -> None:
        """Every command registered in cli.COMMANDS must either be in
        ALLOWED_COMMANDS or in INTENTIONALLY_RESTRICTED below.

        Catches the v0.5.0 bug where `security` was added to cli.COMMANDS
        but forgotten in shell.ALLOWED_COMMANDS — making it invisible to
        the deploy user.
        """
        from boxmunge.cli import COMMANDS

        # Commands deliberately not exposed to the deploy shell (root-only,
        # or wrappers shell.py routes through sudo to the upgrade shim).
        INTENTIONALLY_RESTRICTED = {
            "plugin-consent",    # Internal: deploy steps use the narrow sudo helper.
            "app-keys",          # Internal: deploy steps use the narrow sudo helper.
            "access-helper",     # Internal: the access commands use the narrow sudo helper.
            "init-host",         # Bootstrap-only, runs as root before deploy user exists.
            "_discover-update",  # Internal JSON dispatcher used by the upgrade shim.
            "_audit-seal",  # Sets the audit log's append-only attribute: root only.
            "_audit-rotate",  # The monthly rotation timer's command, as root.
            "_supply-chain-caddy-seed",  # install.sh's: writes Caddy's root:deploy override.
            "_supply-chain-grandfather",  # root install step
            "_caddy-trust-apply",  # root install step
            "_caddy-metrics-apply",  # root install step
            "_caddy-sites-check",  # root install step
            "_caddy-ingress-restore",  # root install step
            "_crowdsec-apply",  # root install step
            "_backup-key-ensure",  # root install step: writes the root-only signing key
            "_kev-prime",  # root install step
            "_aide-rebaseline",  # root install step: replaces AIDE's root-only database
            "retention-apply",  # Operator-only (root): writes journald/CrowdSec/auditd config.
            "hold",  # Operator-only (root): preservation holds; deploy must not see them.
            "unban",             # Operator-only (root): cscli needs root.
            "trust-ip",          # Operator-only (root): the list covers the whole box.
            "retention",         # Operator-only (root): reads docker's and the journal's files.
            "_run-job",          # Internal: one job, run by boxmunge-jobs.service.
            "_plugin-runner",    # Internal: root source-plugin queue runner.
            "_job-runner",       # Internal: boxmunge-jobs.service's queue runner.
            "stash",             # Root-context only; reached via the upgrade shim.
            "container-update",  # Triggered by systemd timer, not by operators.
            "bundle",            # Local-dev only — packages a project on the developer's machine.
            "install-txn",       # Operator-only: dropping a stale install record.
            "project-forget",    # Operator-only (root): drops a registry entry with no project.
            "staging-teardown-all",  # Root-only: run by the upgrade shim before a rollback.
            "userns",            # Root-only: the userns migration, through the upgrade shim.
            "auto-update",       # Root-only: its lock is in root-only upgrade-root/ (`upgrade`
                                 # is the deploy shell's way to update).
            "upgrade-readiness",  # Operator-only: agents use upgrade-check, which runs the
                                  # target release's copy through the upgrade shim.
        }

        for cmd in COMMANDS:
            assert cmd in ALLOWED_COMMANDS or cmd in INTENTIONALLY_RESTRICTED, (
                f"CLI command '{cmd}' is registered in cli.COMMANDS but not "
                f"in shell.ALLOWED_COMMANDS or INTENTIONALLY_RESTRICTED. "
                f"If it's an operator command, add it to ALLOWED_COMMANDS. "
                f"If it's intentionally root-only, add it to "
                f"INTENTIONALLY_RESTRICTED in this test."
            )


class TestDispatchCommand:
    @patch("boxmunge.shell.subprocess.run")
    def test_dispatches_allowed_command(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        run_command("status", [])
        mock_run.assert_called_once_with(["boxmunge-server", "status"])

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_no_args_routes_to_shim(self, mock_run: MagicMock) -> None:
        """Bare `upgrade` from deploy goes through the root-context shim
        (which handles stash + venv swap that need root perms)."""
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade", [])
        mock_run.assert_called_once_with(
            ["sudo", "-n", "/opt/boxmunge/bin/boxmunge-upgrade", "auto"]
        )

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_with_flags_uses_boxmunge_server(self, mock_run: MagicMock) -> None:
        """Flags like --dry-run are pre-flight checks that don't need root."""
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade", ["--dry-run"])
        mock_run.assert_called_once_with(["boxmunge-server", "upgrade", "--dry-run"])

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_target_version_routes_to_shim(self, mock_run: MagicMock) -> None:
        """`upgrade --target VERSION` goes through the root-context shim
        (downloading a specific bundle requires the same privileged path
        as `upgrade auto`)."""
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade", ["--target", "0.3.5"])
        mock_run.assert_called_once_with(
            ["sudo", "-n", "/opt/boxmunge/bin/boxmunge-upgrade", "target", "0.3.5"]
        )

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_repair_deps_routes_to_shim(self, mock_run: MagicMock) -> None:
        """`upgrade --repair-deps` is the shim's repair-deps, the one form
        deploy's sudo rule allows for it (no arguments)."""
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade", ["--repair-deps"])
        mock_run.assert_called_once_with(
            ["sudo", "-n", "/opt/boxmunge/bin/boxmunge-upgrade", "repair-deps"]
        )

    @pytest.mark.parametrize("version", ["\u0668\u0668.\u0661.\u0661", "v0.3.5", "0.3", "0.3.5-beta"])
    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_target_must_be_an_ascii_release_name(
        self, mock_run: MagicMock, version: str, capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A target that is not X.Y.Z or X.Y.Z-rc.N in ASCII digits is refused
        before sudo, saying what a release name looks like."""
        assert run_command("upgrade", ["--target", version]) == 2
        mock_run.assert_not_called()
        assert "--target takes a release version" in capsys.readouterr().err

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_target_without_version_errors(self, mock_run: MagicMock) -> None:
        """`upgrade --target` without a version must fail noisily and must NOT
        be routed onward (neither to the shim nor to boxmunge-server)."""
        rc = run_command("upgrade", ["--target"])
        assert rc != 0
        mock_run.assert_not_called()

    @pytest.mark.parametrize("args", [
        ["--apply"], ["--skip-self-test"], ["--dry-run", "--apply"],
        ["--target", "0.3.5", "--force"], ["force-target", "0.3.5"],
        ["--repair-deps", "0.3.5"], ["--repair-deps", "--dry-run"], ["repair-deps"],
    ])
    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_shim_internal_flags_are_refused(
        self, mock_run: MagicMock, args: list[str], capsys: pytest.CaptureFixture[str],
    ) -> None:
        """`--apply` and friends would run the upgrade in-process as deploy,
        skipping the shim's signature check, venv swap and probation."""
        rc = run_command("upgrade", args)
        assert rc == 2
        mock_run.assert_not_called()
        assert "ERROR:" in capsys.readouterr().err

    @patch("boxmunge.shell.subprocess.run")
    def test_upgrade_help_is_allowed(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        run_command("upgrade", ["--help"])
        mock_run.assert_called_once_with(["boxmunge-server", "upgrade", "--help"])

    @patch("boxmunge.shell.subprocess.run")
    def test_dispatches_with_args(self, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0)
        run_command("prod-deploy", ["myapp", "--dry-run"])
        mock_run.assert_called_once_with(["boxmunge-server", "prod-deploy", "myapp", "--dry-run"])

    def test_rejects_unknown_command(self) -> None:
        assert run_command("bash", []) == 1

    def test_rejects_ls(self) -> None:
        assert run_command("ls", ["/opt/boxmunge"]) == 1

    @patch("boxmunge.shell.handle_scp_upload")
    def test_dispatches_scp_sink(self, mock_scp: MagicMock) -> None:
        run_command("scp", ["-t", "/some/path"])
        mock_scp.assert_called_once_with(["-t", "/some/path"])

    def test_rejects_scp_source(self) -> None:
        assert run_command("scp", ["-f", "/some/path"]) == 1

    @pytest.mark.parametrize("args", [
        ["-p", "-t", "."],                      # scp -O -p bundle.tar.gz deploy@host:
        ["-d", "-t", "."],                      # several files at once
        ["-v", "-p", "-d", "-t", "--", "."],    # OpenSSH's full sink form
    ])
    @patch("boxmunge.shell.handle_scp_upload")
    def test_accepts_every_upload_form_openssh_sends(self, mock_scp: MagicMock,
                                                     args: list[str]) -> None:
        """B-03: OpenSSH puts -v/-r/-p/-d before -t; an upload is an upload."""
        assert run_command("scp", args) == 0
        mock_scp.assert_called_once_with(args)

    @pytest.mark.parametrize("args, words", [
        (["-p", "-f", "x"], "Downloads via scp are not supported"),
        (["-r", "-t", "."], "scp -r"),
        (["-x", "-t", "."], "Unsupported scp command"),
        (["-t", "a", "b"], "Unsupported scp command"),
    ])
    @patch("boxmunge.shell.handle_scp_upload")
    def test_refuses_everything_else_by_name(self, mock_scp: MagicMock, args, words,
                                             capsys) -> None:
        assert run_command("scp", args) == 1
        mock_scp.assert_not_called()
        err = capsys.readouterr().err
        assert words in err and "scp -O" in err

    def test_empty_command_exits_silently(self) -> None:
        """Empty -c '' from SSH session setup must not print anything."""
        with pytest.raises(SystemExit) as exc_info:
            dispatch_command("", [])
        assert exc_info.value.code == 0

    @pytest.mark.parametrize("command", [
        "/usr/lib/openssh/sftp-server",
        "/opt/boxmunge/bin/boxmunge-sftp",
        "sftp-server",
        "internal-sftp",
    ])
    @patch("boxmunge.shell.subprocess.run")
    def test_sftp_is_refused(
        self, mock_run: MagicMock, command: str, capsys: pytest.CaptureFixture[str],
    ) -> None:
        """A-04: sftp-server would run with deploy's full filesystem access,
        outside the allowlist. Uploads use legacy scp (scp -O) instead."""
        assert run_command(command, []) == 1
        mock_run.assert_not_called()
        err = capsys.readouterr().err
        assert "SFTP is disabled" in err
        assert "scp -O" in err


class TestPauseResumeAllowed:
    def test_pause_in_allowlist(self) -> None:
        from boxmunge.shell import ALLOWED_COMMANDS
        assert "pause" in ALLOWED_COMMANDS

    def test_resume_in_allowlist(self) -> None:
        from boxmunge.shell import ALLOWED_COMMANDS
        assert "resume" in ALLOWED_COMMANDS
