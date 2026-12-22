# SPDX-License-Identifier: Apache-2.0
"""_aide-rebaseline: rebuild AIDE's database under boxmunge's rules once, when
that is safe (aide_rebaseline). Started by install.sh as a background unit;
root only: the database is root's."""
from __future__ import annotations

import os
import sys

from boxmunge.aide_rebaseline import GENERATION, Skipped, rebaseline
from boxmunge.commands.argv import parse_args
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_operation, log_warning
from boxmunge.paths import BoxPaths

COMPONENT = "aide"


def cmd_aide_rebaseline(args: list[str]) -> None:
    parse_args("_aide-rebaseline", args)
    if not running_as_root():
        print("ERROR: _aide-rebaseline reads and replaces AIDE's root-only database. "
              "install.sh starts it as root; there is nothing to run by hand.", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        status, message = rebaseline(paths, paths.root)
    except Skipped as e:
        print(f"AIDE rebaseline skipped: {e}")
        return
    if status == "failed":
        # No marker: the next upgrade starts the rebaseline again.
        log_warning(COMPONENT, message, paths)
        print(f"WARNING: AIDE rebaseline: {message}", file=sys.stderr)
        sys.exit(1)
    # Rebuilt, current or refused (recorded for health): done, so upgrades stop starting it.
    atomic_write_bytes(paths.aide_rules_written, f"{GENERATION}\n".encode(), mode=0o600,
                       owner=(os.geteuid(), os.getegid()))
    if status == "refused":
        log_warning(COMPONENT, message, paths)
        print(f"WARNING: AIDE rebaseline: {message}", file=sys.stderr)
        return
    log_operation(COMPONENT, message, paths)
    print(f"AIDE rebaseline: {message}")
