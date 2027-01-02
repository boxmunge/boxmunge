# SPDX-License-Identifier: Apache-2.0
"""Restricted boxmunge shell — login shell for the deploy user.

Parses SSH commands, dispatches boxmunge commands, and rejects everything else.
Handles scp uploads by routing them through the reception handler.
"""

from __future__ import annotations

import os
import pwd
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import MutableMapping

from boxmunge import shell_scope
from boxmunge.access.session import SessionRefused
from boxmunge.as_deploy import shell_environment
from boxmunge.commands.access_cmd import ROOT_VERBS
from boxmunge.commands.usage import USAGE
from boxmunge.paths import BoxPaths
from boxmunge.shell_history import open_history

# Every command the deploy shell accepts. This is the complete allowlist.
ALLOWED_COMMANDS: set[str] = {
    # `access`: a key's own access; the root-only verbs are refused below
    "access",
    # Host operations
    "help", "agent-help", "doctor", "status", "test-alert", "handshake", "version",
    # Project lifecycle
    "add-git-project", "stage", "promote", "unstage",
    "prod-deploy", "rollback", "project-delete", "diff",
    "plugin-deploy", "plugin-rollback", "plugin-status", "plugin-layouts", "plugin-update",
    "project-add", "project-list",
    "pause", "resume", "recover",
    # Data: `data adopt` names an anonymous volume; `data chown` gives a
    # service's data to its new user
    "data",
    # Inbox
    "inbox",
    # Secrets
    "secrets",
    # Container security & CVE policy.
    # - `security` (no args / <project>): introspection
    # - `security scan|suppress|unsuppress|resume`: mutating
    # Operator-only forms (host-scope suppressions, scan --apply-held, kev-watch,
    # autofix-queue) are refused by operator_only_reason below.
    "security",
    # Project operations.
    # `check` is read-only. `check-all` is the timer-driven mutator: it
    # writes per-project health state, can call compose_down on critical
    # results, and emits Pushover notifications. Use `check-all --read-only`
    # for an introspection-only run that prints the report without side
    # effects. The deploy user has access to both forms; the systemd timer
    # at systemd/boxmunge-health.service uses the mutator form.
    "check", "check-all", "log", "logs",
    "backup", "backup-all", "backup-sync",
    # The signing key's public half; `rotate` is refused by operator_only_reason
    "backup-key",
    # `backup-remote show` is read-only and masks every credential to its last
    # four characters, so deploy may see where its backups go and how the last
    # sync went. `set` writes root's rclone.conf and boxmunge.yml: refused by
    # operator_only_reason below (and by the command itself when not root).
    "backup-remote",
    "restore", "validate",
    "caddy-status", "test-restore", "rehearse",
    # Domains and certificates (read-only; tls-log shows one project's entries)
    "domains", "domain", "tls-log",
    # `certs retry <project>`: a forced Caddy reload, once per 15 minutes on the box
    "certs",
    # TUI
    "console",
    # Health audit
    "health",
    # Jobs: start a job action and follow it; list what is queued or running
    "job", "jobs", "ui", "plugin",
    # Supply chain: the views, approve, pin and unpin. skip-cooldown,
    # accept-drift and --host are refused by operator_only_reason below.
    "supply-chain",
    # Application identity: the deploy-side verbs; the owner's steps (reconcile,
    # retire, prune, restore, offbox-adopt, keys-rotate, brand clear,
    # journal-quota, retry-start-up) are refused by operator_only_reason below.
    "identity",
    # Self-test
    "self-test",
    # Upgrade (auto-update is root's: its timer runs it, and it locks
    # upgrade-root/upgrade.lock, which deploy cannot open). upgrade-howto
    # and upgrade-check run as deploy and reach the shim's guide and check
    # verbs through sudo themselves.
    "upgrade", "upgrade-howto", "upgrade-check",
    # Docker patching: `--status` (root's health record) and `--now` (root's
    # fixed boxmunge-docker-patch helper); every other form is refused by
    # operator_only_reason below.
    "docker-patch",
    # MCP server
    "mcp-serve",
}

# USAGE entries that are not box commands for an operator to run: the root
# bootstrap script, the commands the upgrade shim, a timer, the job runner or
# a deploy step run (prod-deploy reaches app-keys and plugin-consent through
# their fixed sudo helpers), and the userns migration (the shim's userns-*
# subcommands).
NOT_OPERATOR_COMMANDS: frozenset[str] = frozenset({
    "init-host", "userns", "staging-teardown-all", "app-keys", "access-helper", "plugin-consent",
    "_discover-update", "_audit-rotate", "_run-job", "_job-runner",
    "_plugin-runner", "_supply-chain-caddy-seed", "_supply-chain-grandfather",
    "_caddy-trust-apply", "_caddy-metrics-apply", "_caddy-sites-check", "_caddy-ingress-restore", "_crowdsec-apply",
    "_kev-prime", "_backup-key-ensure", "_audit-seal", "_aide-rebaseline",
})

# Commands the deploy shell refuses outright: documented, but run as root.
OPERATOR_ONLY_COMMANDS: frozenset[str] = frozenset(
    set(USAGE) - ALLOWED_COMMANDS - NOT_OPERATOR_COMMANDS)


def _supervisor_only(action: str) -> bool:
    """Whether `action` names a supervisor_only action. The registry is
    imported here, for a `job run` or a supply-chain verb only."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.result import ActionError
    try:
        return build_registry().get(action).supervisor_only
    except ActionError:
        return False   # an unknown action: `job run` refuses it itself


def _supply_chain_operator_only(args: list[str]) -> str | None:
    """A supply-chain form refused here: any --host (host-scope decisions),
    and a supervisor_only verb (skip-cooldown, accept-drift: they weaken the
    cooldown or the drift check, spec decision 7), wherever the options sit."""
    from boxmunge.commands.supply_chain_decide import DECISION_VERBS, options, verb_of
    if any(o == "--host" or o.startswith("--host=") for o in options(args)):
        return "host-scope supply-chain decisions apply to every project and are operator-only"
    verb = verb_of(args)
    if verb is not None and _supervisor_only(DECISION_VERBS[verb].action):
        return (f"`supply-chain {verb}` sets aside a supply-chain control and is "
                f"operator-only: run it as the supervisor account: sudo boxmunge-server "
                f"supply-chain {' '.join(shlex.quote(a) for a in args)}")
    return None


def _identity_operator_only(args: list[str]) -> str | None:
    """An owner's identity step: it runs as root, never through the deploy shell."""
    from boxmunge.commands.identity_cmd import ROOT_SUBCOMMANDS
    if args[:1] and args[0] in ROOT_SUBCOMMANDS:
        return (f"identity {args[0]} is the owner's step: run it as the supervisor account: "
                f"sudo boxmunge-server identity {' '.join(shlex.quote(a) for a in args)}")
    return None


def operator_only_reason(command: str, args: list[str]) -> str | None:
    """Why this form of an allowed command is refused here, or None.

    Some forms of an allowed command reach beyond one project and stay
    operator-only: run them as the supervisor account, not through the
    deploy shell.
    """
    if command == "access" and args[:1] and args[0] in ROOT_VERBS:
        return f"access {args[0]} is the supervisor account's step: sudo boxmunge-server access {args[0]}"
    if command == "security" and args[:1] in (["suppress"], ["unsuppress"]) \
            and "--host" in args:
        return (
            "host-scope suppressions apply to every project on the box and "
            "are operator-only"
        )
    if command == "security" and args[:1] == ["scan"] and "--apply-held" in args:
        return (
            "applying quarantines held by the CVE circuit breaker is "
            "operator-only"
        )
    if command == "security" and args[:1] == ["kev-watch"]:
        return (
            "the KEV watch is run by its systemd timer as root and is "
            "operator-only"
        )
    if command == "supply-chain":
        return _supply_chain_operator_only(args)
    if command == "identity":
        return _identity_operator_only(args)
    # An allow-list: only the read-only forms (`show`, help, and a bare
    # `backup-key` for its usage error); everything else is root's.
    if command == "backup-key" and args and args[0] not in ("show", "-h", "--help"):
        return ("rotating the backup signing key is root's: sudo boxmunge-server "
                "backup-key rotate")
    if command == "backup-remote" and args and args[0] not in ("show", "-h", "--help"):
        return ("setting the off-site remote writes root's rclone.conf and boxmunge.yml: "
                "sudo boxmunge-server backup-remote set")
    if command == "job" and args[:1] == ["run"]:
        named = [a for a in args[1:] if not a.startswith("-")][:1]
        if named and _supervisor_only(named[0]):
            return (f"{named[0]} is supervisor-only: run it as the supervisor account: "
                    f"sudo boxmunge-server job {' '.join(shlex.quote(a) for a in args)}")
    if command == "docker-patch" and args not in (["--status"], ["--now"], ["-h"], ["--help"]):
        return ("the deploy shell runs only `docker-patch --status` and `docker-patch --now`; "
                "the scheduled run is its timer's")
    if command == "security" and args[:1] == ["autofix-queue"]:
        # Deliberately refused: it patches and restarts any project as root.
        # The scans start its unit; a deploy-shell `security scan <project>`
        # runs that project's own patch itself.
        return (
            "the urgent autofix queue is run by boxmunge-autofix.service as root "
            "and is operator-only"
        )
    return None


def _shell_banner() -> str:
    """Build the interactive-shell banner including the installed version."""
    from boxmunge.version import get_build_version
    return f"""\
boxmunge deploy shell ({get_build_version()})

This is a restricted shell. Available commands:

  help                Show all commands
  agent-help          AI agent orientation
  version             Show installed boxmunge version
  status              Dashboard of all projects
  plugin-deploy <name>   Redeploy a source plugin through the root runner
  plugin-layouts <name>  Fetch edited source-plugin layouts (tar; --id for JSON)
  plugin-rollback <name> Restore the previous plugin image
  plugin-update <name> --version X  Update a signed registry plugin
  plugin-status <name>   Show the last plugin request result
  prod-deploy <project>  Deploy to production (skip staging)
  stage <project>     Stage for verification
  promote <project>   Promote staging to production
  inbox               List uploaded bundles
  secrets             Manage secrets

Upload bundles with: scp -O -P 922 (or the SSH port chosen at install) bundle.tar.gz deploy@<host>:

Run 'help' for the full command list.
"""


def parse_shell_command(command_string: str) -> tuple[str, list[str]]:
    """Parse an SSH command string into (command, args).

    Returns ("", []) for empty/whitespace input.
    Returns ("scp", args) for scp protocol commands.
    Silently strips a leading 'boxmunge' prefix so that
    'boxmunge help' and 'help' are equivalent.

    Raises ValueError when the quoting is unbalanced. Guessing (for example
    by splitting on whitespace) would run a command with arguments the
    caller did not write.
    """
    stripped = command_string.strip()
    if not stripped:
        return "", []

    parts = shlex.split(stripped)

    # Strip leading 'boxmunge' so agents/users can type either form
    if parts and parts[0] == "boxmunge":
        parts = parts[1:]
    if not parts:
        return "", []

    return parts[0], parts[1:]


_SCP_UPLOAD = ("scp -O -P 922 (or the SSH port chosen at install) bundle.tar.gz "
               "deploy@<host>:")
# What OpenSSH's client puts before `-t` in the sink command it runs here
# (`scp [-v] [-r] [-p] [-d] -t [--] <target>`): -v verbose, -p the file's
# times follow (the sink takes them as sent), -d the target is a directory.
# The sink always runs as `/usr/bin/scp -t <session dir>`.
_SCP_SINK_FLAGS = frozenset({"-v", "-p", "-d"})


def scp_refusal(args: list[str]) -> str | None:
    """Why an scp command is refused, or None for an upload of files."""
    if "-t" not in args or "-f" in args[:args.index("-t")]:
        return "Downloads via scp are not supported."
    flags, targets = args[:args.index("-t")], args[args.index("-t") + 1:]
    if "-r" in flags:
        return "Directory uploads (scp -r) are not supported: upload the bundle file itself."
    if targets[:1] == ["--"]:
        targets = targets[1:]
    if set(flags) - _SCP_SINK_FLAGS or len(targets) != 1:
        return f"Unsupported scp command: scp {' '.join(args)}."
    return None


def handle_scp_upload(args: list[str]) -> None:
    """Handle an scp upload by receiving to a temp dir, then filing to inbox.

    Delegates to the real scp binary for protocol handling, with the
    destination rewritten to a private directory for this session under the
    inbox temp area. Concurrent uploads share that area, so this session
    files and removes only what it received itself. The client's own target
    path is ignored.
    """
    from boxmunge.reception import receive_bundle

    paths = BoxPaths()
    # A hangup or kill mid-transfer would otherwise skip the cleanup below and
    # strand this session's partial upload. Installed before the directory
    # exists, so no window leaves one behind.
    for signum in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(signum, _exit_on_signal)
    session_dir: Path | None = None
    try:
        paths.inbox_tmp.mkdir(parents=True, exist_ok=True)
        _sweep_abandoned_uploads(paths)
        session_dir = Path(tempfile.mkdtemp(dir=paths.inbox_tmp, prefix="scp-"))
        result = subprocess.run(["/usr/bin/scp", "-t", str(session_dir)], check=False)
        if result.returncode != 0:
            print("ERROR: scp upload failed.", file=sys.stderr)
            sys.exit(1)

        received_files = sorted(session_dir.iterdir())
        if not received_files:
            print("ERROR: No file received.", file=sys.stderr)
            sys.exit(1)

        for received in received_files:
            try:
                dest = receive_bundle(received, paths)
                print(f"Received: {dest.name}")
            except (ValueError, SessionRefused) as e:
                print(f"ERROR: {e}", file=sys.stderr)
                sys.exit(1)
    finally:
        if session_dir is not None:
            shutil.rmtree(session_dir)


# Uploads untouched for this long were abandoned by a session that could not
# clean up (SIGKILL, power loss). A live transfer writes continuously, so its
# newest mtime is always recent.
_ABANDONED_UPLOAD_SECONDS = 24 * 3600


def _newest_mtime(path: Path) -> float:
    newest = path.lstat().st_mtime
    if path.is_dir() and not path.is_symlink():
        for child in path.rglob("*"):
            newest = max(newest, child.lstat().st_mtime)
    return newest


def _sweep_abandoned_uploads(paths: BoxPaths) -> None:
    """Remove session dirs, and flat files from the old shared layout, idle for a day.

    An entry that cannot be removed is logged and left; it must not stop
    this upload.
    """
    from boxmunge.log import log_warning
    cutoff = time.time() - _ABANDONED_UPLOAD_SECONDS
    for entry in paths.inbox_tmp.iterdir():
        try:
            if _newest_mtime(entry) >= cutoff:
                continue
            if entry.is_dir() and not entry.is_symlink():
                shutil.rmtree(entry)
            else:
                entry.unlink()
        except FileNotFoundError:
            continue  # its own session finished and cleaned up meanwhile
        except OSError as e:
            log_warning("upload", f"cannot remove abandoned upload {entry}: {e}", paths)


def _exit_on_signal(signum: int, _frame: object) -> None:
    sys.exit(128 + signum)


def run_command(command: str, args: list[str]) -> int:
    """Run a single boxmunge command. Returns exit code.

    For scp -t: handle upload via reception handler.
    For allowed commands: run boxmunge as subprocess.
    For everything else: print error and return 1.
    """
    if command == "exit" or command == "quit":
        sys.exit(0)

    paths = BoxPaths()
    session = shell_scope.open_session(paths, command, args)
    if session is None:
        return 1

    if command == "scp":
        refusal = scp_refusal(args) or shell_scope.upload_refusal(session)
        if refusal:
            print(f"ERROR: {refusal} Upload a bundle with: {_SCP_UPLOAD}", file=sys.stderr)
            return 1
        handle_scp_upload(args)
        return 0

    # SFTP subsystem — sshd routes this through the login shell as:
    #   boxmunge-shell -c "/opt/boxmunge/bin/boxmunge-sftp"
    # deploy gets no SFTP: sftp-server would run with deploy's full
    # filesystem access, outside this allowlist (A-04). Uploads use legacy
    # scp (`scp -O`), received above through `scp -t`.
    cmd_base = os.path.basename(command) if "/" in command else command
    if cmd_base in ("sftp-server", "boxmunge-sftp", "internal-sftp"):
        from boxmunge.sftp_receive import SFTP_REFUSAL
        print(SFTP_REFUSAL, file=sys.stderr)
        return 1

    if not session.is_owner and command in (ALLOWED_COMMANDS | OPERATOR_ONLY_COMMANDS) - {"help"}:
        return shell_scope.run_scoped(session, command, args, paths)

    if command in OPERATOR_ONLY_COMMANDS:
        print(
            f"ERROR: {command} is operator-only: run it on the box as root: "
            f"sudo boxmunge-server {shlex.join([command, *args])}",
            file=sys.stderr,
        )
        return 1

    if command not in ALLOWED_COMMANDS:
        print(
            f"ERROR: Unknown command '{command}'. "
            "Run 'help' for available commands.",
            file=sys.stderr,
        )
        return 1

    denied = operator_only_reason(command, args)
    if denied is not None:
        print(
            f"ERROR: Not available in the deploy shell: {denied}. "
            "Ask the operator to run it as the supervisor account.",
            file=sys.stderr,
        )
        return 1

    if command == "upgrade":
        return _run_upgrade(args)
    if command == "help":
        return _run_help(args)

    result = subprocess.run(["boxmunge-server", command] + args)
    return result.returncode


def _run_help(args: list[str]) -> int:
    """Run `help` in-process, so it can say which commands this shell refuses."""
    from boxmunge.commands.help import cmd_help
    try:
        cmd_help(args, deploy_shell=True)
    except SystemExit as e:
        return int(e.code or 0)
    raise AssertionError("cmd_help returned instead of exiting")


# `upgrade` forms deploy may use. --dry-run and --help run in-process and
# write nothing; everything else needs root and goes through the shim.
_UPGRADE_IN_PROCESS = (["--dry-run"], ["-h"], ["--help"])


def _run_upgrade(args: list[str]) -> int:
    """Route `upgrade` the same way MCP does: through the sudo shim.

    The shim (root, via a sudo rule scoped to `auto`, `target <version>`,
    `repair-deps` and `clear-blocklist <version>`) verifies the release signature, swaps venvs and runs
    probation, or for --repair-deps installs the live release's hash-pinned
    dependencies. The shim-internal `--apply` would do none of that if run
    here as deploy, so it is refused, as is anything else this function does
    not recognise.
    """
    from boxmunge.release_version import ReleaseVersionError
    from boxmunge.upgrade_shim import clear_blocklist_command, repair_deps_command, shim_command

    if not args:
        argv = shim_command(BoxPaths())
    elif args == ["--repair-deps"]:
        argv = repair_deps_command(BoxPaths())
    elif args[0] == "--clear-blocklist":
        if len(args) != 2:
            print("ERROR: --clear-blocklist takes exactly one version "
                  "(e.g. `upgrade --clear-blocklist 0.13.6`)", file=sys.stderr)
            return 2
        try:
            argv = clear_blocklist_command(BoxPaths(), args[1])
        except ReleaseVersionError as e:
            print(f"ERROR: --clear-blocklist takes a release version: {e}", file=sys.stderr)
            return 2
    elif args[0] == "--target":
        if len(args) != 2 or not args[1]:
            print(
                "ERROR: --target takes exactly one version "
                "(e.g. `upgrade --target 0.3.5`)",
                file=sys.stderr,
            )
            return 2
        try:
            argv = shim_command(BoxPaths(), target=args[1])
        except ReleaseVersionError as e:
            print(f"ERROR: --target takes a release version: {e} "
                  f"(e.g. `upgrade --target 0.3.5`)", file=sys.stderr)
            return 2
    elif args in _UPGRADE_IN_PROCESS:
        argv = ["boxmunge-server", "upgrade", *args]
    else:
        print(
            f"ERROR: `upgrade {' '.join(args)}` is not available from the deploy shell. "
            "Use `upgrade`, `upgrade --target <version>`, `upgrade --repair-deps`, "
            "`upgrade --clear-blocklist <version>` or `upgrade --dry-run`.",
            file=sys.stderr,
        )
        return 2
    return subprocess.run(argv).returncode


def dispatch_command(command: str, args: list[str]) -> None:
    """Dispatch a single command and exit. Used for non-interactive mode."""
    if not command:
        # Empty command from -c "" — exit silently. This happens during
        # SSH session setup (e.g., before SFTP subsystem starts). Printing
        # anything to stdout would corrupt the SFTP protocol channel.
        sys.exit(0)

    sys.exit(run_command(command, args))


def interactive_loop() -> None:
    """Run an interactive command loop for human SSH sessions."""
    print(_shell_banner())
    session = shell_scope.open_session(BoxPaths(), "", [])
    if session is None:
        sys.exit(1)
    # The history is one file for the account, so only the owner's session reads it.
    history = open_history() if session.is_owner else None
    while True:
        try:
            line = input("boxmunge> ")
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if history:
            history.record(line)
        try:
            command, args = parse_shell_command(line)
        except ValueError as e:
            _report_parse_error(e)
            continue
        if not command:
            continue
        cmd_base = os.path.basename(command) if "/" in command else command
        if cmd_base in ("sftp-server", "boxmunge-sftp", "scp"):
            print("ERROR: This command is not available in interactive mode.", file=sys.stderr)
            continue
        run_command(command, args)


def _report_parse_error(error: ValueError) -> None:
    print(f"ERROR: cannot parse command ({error}). Check the quoting and retry.",
          file=sys.stderr)


def _dispatch_string(command_string: str) -> None:
    try:
        command, args = parse_shell_command(command_string)
    except ValueError as e:
        _report_parse_error(e)
        sys.exit(2)
    dispatch_command(command, args)


def restrict_environment(env: MutableMapping[str, str]) -> None:
    """Keep only as_deploy.KEPT_ENV and LC_*; set PATH and the account's own variables."""
    kept = shell_environment(env, pwd.getpwuid(os.getuid()))
    env.clear()
    env.update(kept)


def main() -> None:
    """Entry point for the boxmunge-shell login shell.

    Called by SSH as: boxmunge-shell -c "command string"
    Or with SSH_ORIGINAL_COMMAND env var when using ForceCommand.
    With no command: starts an interactive loop.
    """
    restrict_environment(os.environ)
    from boxmunge.cmd_hint import mark_deploy_shell
    mark_deploy_shell()
    # SSH passes the command via -c when used as a login shell
    if len(sys.argv) >= 3 and sys.argv[1] == "-c":
        _dispatch_string(sys.argv[2])
        return

    # ForceCommand mode
    command_string = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if command_string:
        _dispatch_string(command_string)
        return

    # No command — interactive session
    interactive_loop()
