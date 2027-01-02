# SPDX-License-Identifier: Apache-2.0
"""_aide-rebaseline: rebuild AIDE's database under boxmunge's rules once, when
that is safe (aide_rebaseline). Started by install.sh as a background unit;
root only: the database is root's.

The upgrade that starts it is still running: it goes on to move the box's access
into its new files, and may yet roll back. So the check starts when nothing holds
the upgrade lock any more, and only in the release that is then live."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from boxmunge.aide_rebaseline import GENERATION, Skipped, failed, rebaseline
from boxmunge.commands.argv import parse_args
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_walk import running_as_root
from boxmunge.lock_holder import lock_holder
from boxmunge.log import log_operation, log_warning
from boxmunge.paths import BoxPaths

COMPONENT = "aide"
# Above every limit the shim sets on what runs under its lock (scripts/boxmunge-upgrade.d):
# 60 minutes for running jobs to end (JOBS_GATE_WAIT_SECS), then 10 for a rollback's teardown,
# and the one hour after which check-probation alerts that no upgrade takes this long
# (LOCK_SKIPS_ALERT). The self-test unit holds the same lock for at most 80 minutes.
LOCK_WAIT_SECS = 3 * 3600
LOCK_POLL_SECS = 5


class _LockHeld(Exception):
    """The upgrade lock was still held when LOCK_WAIT_SECS ran out."""


def _wait_for_upgrade(paths: BoxPaths) -> None:
    """Return once nothing holds the upgrade lock. The holder is read from
    /proc/locks and the lock is never taken, so the shim, a health tick or a
    rollback never finds it busy because of this wait."""
    deadline = time.monotonic() + LOCK_WAIT_SECS
    while paths.upgrade_lock.exists() and (holder := lock_holder(paths.upgrade_lock)):
        if time.monotonic() >= deadline:
            raise _LockHeld(f"the upgrade lock was still held after {LOCK_WAIT_SECS // 3600} hours ({holder})")
        time.sleep(LOCK_POLL_SECS)


def _release_is_live(paths: BoxPaths) -> bool:
    """Whether this process runs from the slot env-active points at. Not after a
    rollback, nor after an upgrade that stopped before it switched."""
    active = paths.root / "env-active"
    return not active.is_symlink() or Path(sys.prefix).resolve() == active.resolve()


def _wait_until_live(paths: BoxPaths) -> None:
    _wait_for_upgrade(paths)
    if not _release_is_live(paths):
        raise Skipped("the release that started it is not the live one; the next upgrade starts it again")


def _run(paths: BoxPaths) -> tuple[str, str]:
    """rebaseline between two looks at the upgrade: its verdict counts only for
    the release that is live, and an upgrade or rollback can begin while AIDE runs."""
    try:
        _wait_until_live(paths)
        verdict = rebaseline(paths, paths.root)
        _wait_until_live(paths)
    except _LockHeld as e:
        return failed(paths, f"{e}, so the AIDE rebuild was not completed; the next upgrade starts it again")
    return verdict


def cmd_aide_rebaseline(args: list[str]) -> None:
    parse_args("_aide-rebaseline", args)
    if not running_as_root():
        print("ERROR: _aide-rebaseline reads and replaces AIDE's root-only database. "
              "install.sh starts it as root; run it by hand (with sudo) only when health says so.", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        status, message = _run(paths)
    except Skipped as e:
        print(f"AIDE rebaseline skipped: {e}")
        return
    if status == "failed":
        # No marker: the next upgrade starts the rebaseline again.
        log_warning(COMPONENT, message, paths)
        print(f"WARNING: AIDE rebaseline: {message}", file=sys.stderr)
        sys.exit(1)
    # Built, rebuilt, current or refused (recorded for health): done, so upgrades stop starting it.
    atomic_write_bytes(paths.aide_rules_written, f"{GENERATION}\n".encode(), mode=0o600,
                       owner=(os.geteuid(), os.getegid()))
    if status == "refused":
        log_warning(COMPONENT, message, paths)
        print(f"WARNING: AIDE rebaseline: {message}", file=sys.stderr)
        return
    log_operation(COMPONENT, message, paths)
    print(f"AIDE rebaseline: {message}")
