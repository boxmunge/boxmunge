# SPDX-License-Identifier: Apache-2.0
"""boxmunge-server userns {check,migrate,rollback,commit} — root only.

Run through the upgrade shim (`sudo /opt/boxmunge/bin/boxmunge-upgrade
userns-migrate [--check] | userns-rollback | userns-commit`), which holds
upgrade.lock and refuses a migration during a probation. migrate, rollback
and commit refuse to run unless they inherited that lock, held, so they
cannot race an upgrade.
Not in the deploy shell's command list.
"""
from __future__ import annotations

import fcntl
import os
import sys
from pathlib import Path

from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.config import ConfigError
from boxmunge.docker_run import DockerError
from boxmunge.fileutil import LockError
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.paths import BoxPaths
from boxmunge.redeploy_hint import redeploy_or_bare
from boxmunge.userns import offset as uo
from boxmunge.userns.daemon_config import DaemonConfigError
from boxmunge.userns.images import IMAGES_DIR, ImageError
from boxmunge.userns.inventory import Inventory, take_inventory
from boxmunge.userns.journal import (
    FORWARD, JournalError, State, finish_hint, load_journal, state,
)
from boxmunge.userns.preflight import PreflightRefused, Report, preflight
from boxmunge.userns.shift import ShiftRefused
from boxmunge.userns.switch import MigrationError, host_ids, switch_interrupted
from boxmunge.userns.volumes import VolumeError
from boxmunge.userns.ui_state import ui_state
from boxmunge.userns.offsite_ack import record_ack, requires_ack

_SUBCOMMANDS = ("check", "migrate", "rollback", "commit", "offsite-needed", "offsite-ack")
_SHIM = "sudo /opt/boxmunge/bin/boxmunge-upgrade"
# scripts/boxmunge-upgrade.d/state.sh, acquire_lock: the descriptor the shim
# holds the root-only lock on.
SHIM_LOCK_FD = 9
# `userns offsite-needed`: 0 means an acknowledgement is needed. "Not needed"
# has its own code, which no refusal, error or crash exits with, so nothing
# but this answer lets the shim skip the prompt (usernsbridge.sh).
OFFSITE_NOT_NEEDED = 3
# Completed rollback, with failed projects recorded in the journal. Unlike 1
# (refused or interrupted), the prior store is restored and the marker cleared.
# The shim preserves this code; keep it distinct from the off-site probe's 3.
ROLLBACK_PROJECTS_FAILED = 4


def _held_on(fd: int, path: Path) -> bool:
    """Is `fd` the lock file at `path`, and is that lock held?"""
    try:
        held, name = os.fstat(fd), os.lstat(path)
    except OSError:
        return False
    if (held.st_dev, held.st_ino) != (name.st_dev, name.st_ino):
        return False
    probe = open_regular_nofollow(path, os.O_RDONLY)
    try:
        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True  # held, by the descriptor the shim passed down
    finally:
        os.close(probe)
    return False


def require_upgrade_lock_held(paths: BoxPaths, fd: int = SHIM_LOCK_FD) -> None:
    """Refuse unless the shim took the upgrade lock on this descriptor and
    handed it down, so no upgrade can run beside the migration."""
    if not _held_on(fd, paths.upgrade_lock):
        raise SystemExit(f"ERROR: run this through the shim: {_SHIM} userns-<subcommand>")


def run_check(paths: BoxPaths) -> int:
    """One read-only pass that always ends with a verdict and exits 0: what
    stops it (the journal, the subid files, the daemon) is a refusal row.
    A migration stopped before its switch resumes through phase 0's checks
    (engine._phase0), so those run here as the resume will run them."""
    try:
        if state(load_journal(paths)) is State.NONE and uo.recorded_offset(paths) is not None:
            # Born remapped (a fresh install): no migration ever ran, and none is due.
            print("VERDICT: already remapped; nothing to migrate")
            return 0
        ui_report = Report()
        ui_state(paths, ui_report)
        if not ui_report.ok:
            print(ui_report.text())
            return 0
        journal = load_journal(paths)
        at, hint = state(journal), finish_hint(journal, _SHIM + " ")
        if at is State.MIGRATING and not journal.reached("switched"):
            if switch_interrupted(paths, journal.daemon_json):
                print("the switch to the remapped daemon was interrupted: the resume puts the "
                      "old daemon back on its prior config before it runs its checks, so they "
                      "cannot run here")
                print(f"VERDICT: {hint}")
                return 0
            print(hint)
            s, inv = journal.offset, take_inventory(paths)
            if journal.inventory:
                inv = inv.with_running_from(Inventory.from_json(journal.inventory))
        elif at in (State.NONE, State.ROLLED_BACK):  # those two start from phase 0
            s, inv = uo.allocate_offset(uo.ETC, host_ids()), take_inventory(paths)
        else:
            print(f"VERDICT: {hint}")
            return 0
        from boxmunge.userns.steps import done_so_far
        report = preflight(paths, inv, direction=FORWARD, offset=s, images_dir=IMAGES_DIR,
                           done=done_so_far(paths, journal if at is State.MIGRATING else None))
        print(f"remap offset: {s}")
    except (JournalError, uo.RemapError, DockerError, DaemonConfigError, OSError,
            ValueError) as e:
        report = Report(refusals=[f"the check could not run to the end: {e}"])
    print(report.text())
    return 0  # a report, never a failed upgrade


def _run(paths: BoxPaths, sub: str, *, upgrade_target: str | None = None) -> None:
    from boxmunge.userns.commit import commit
    from boxmunge.userns.daemon_ctl import SystemdDaemon, SystemdTimers
    from boxmunge.userns.engine import migrate
    from boxmunge.userns.rollback import rollback
    from boxmunge.userns.steps import left_alone
    if sub == "migrate":
        j = migrate(paths, daemon=SystemdDaemon(), timers=SystemdTimers(),
                    upgrade_target=upgrade_target)
        failed = sorted(k for k, v in j.items.items()
                        if k.startswith("project:") and v.startswith("failed"))
        print("Migration applied." + (f" Not healthy, on the maintenance page: {failed}"
                                      if failed else ""))
    elif sub == "rollback":
        j = rollback(paths, daemon=SystemdDaemon(), timers=SystemdTimers())
        failed = sorted((k.split(":", 1)[1], v) for k, v in j.items.items()
                        if k.startswith(("rb-project:", "abort:")) and v.startswith("failed"))
        print(f"Rolled back to the prior store; {len(failed)} project(s) did not come back: "
              + ", ".join(project for project, _ in failed) if failed
              else "Rolled back to the prior store.",
              file=sys.stderr if failed else sys.stdout, flush=True)
        for line in left_alone(j):
            print(line)
        for project, why in failed:
            print(f"FAILED {project}: {why}. Inspect `boxmunge logs {project}`, fix the "
                  f"reported error, then run `{redeploy_or_bare(paths, project)}`.",
                  file=sys.stderr)
        if failed:
            # Compose and smoke-test output scroll the first summary away:
            # repeat it as the last line, after everything else is flushed.
            sys.stdout.flush()
            print(f"Rolled back to the prior store; {len(failed)} project(s) did not come "
                  "back: " + ", ".join(project for project, _ in failed)
                  + " (details above)", file=sys.stderr, flush=True)
            sys.exit(ROLLBACK_PROJECTS_FAILED)
    else:
        commit(paths)
        print("Committed: the old root is deleted; rollback is no longer offered.")


def cmd_userns(args: list[str]) -> None:
    if not args:
        usage_error("userns", "missing required argument")
    sub = args[0]
    allowed = ({"--how", "--target"} if sub == "offsite-ack" else
               {"--upgrade-target"} if sub == "migrate" else set())
    parsed = parse_args("userns", args[1:], flags={"--auto"}, options=allowed)
    automatic = parsed.has("--auto")
    if automatic and sub != "commit":
        usage_error("userns", "--auto is only valid with commit")
    if sub == "offsite-ack" and (parsed.get("--how") not in ("typed", "flag")
                                  or not parsed.get("--target")):
        usage_error("userns", "offsite-ack needs --how typed|flag and --target VERSION")
    if sub not in _SUBCOMMANDS:
        usage_error("userns", f"unknown subcommand {sub!r}")
    if os.geteuid() != 0:
        print(f"ERROR: userns {sub} runs as root, through: {_SHIM} userns-...", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        if sub == "offsite-needed":
            sys.exit(0 if requires_ack(paths) else OFFSITE_NOT_NEEDED)
        if sub == "offsite-ack":
            record_ack(paths, how=parsed.get("--how"), by=os.environ.get("SUDO_USER") or "root",
                       target=parsed.get("--target"))
            return
        if sub == "check":
            sys.exit(run_check(paths))
        require_upgrade_lock_held(paths)
        if automatic:
            from boxmunge.userns.autocommit import run_auto
            sys.exit(run_auto(paths))
        from boxmunge.userns.daemon_ctl import ControlError
        try:
            _run(paths, sub, upgrade_target=parsed.get("--upgrade-target"))
        except ControlError as e:
            raise MigrationError(str(e)) from e
    except PreflightRefused as e:
        print(e.report.text(), file=sys.stderr)
        sys.exit(1)
    except (MigrationError, JournalError, LockError, DockerError, ShiftRefused, VolumeError,
            ImageError, DaemonConfigError, uo.RemapError, ConfigError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2 if sub == "offsite-needed" else 1)
