# SPDX-License-Identifier: Apache-2.0
"""_aide-rebaseline: rebuild AIDE's database under boxmunge's rules once, when
that is safe (aide_rebaseline). Started by install.sh as a background unit;
root only: the database is root's."""
from __future__ import annotations

import sys

from boxmunge.aide_rebaseline import Skipped, rebaseline
from boxmunge.commands.argv import parse_args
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
    if status in ("rebuilt", "current"):
        log_operation(COMPONENT, message, paths)
        print(f"AIDE rebaseline: {message}")
        return
    log_warning(COMPONENT, message, paths)
    print(f"WARNING: AIDE rebaseline: {message}", file=sys.stderr)
    sys.exit(1 if status == "failed" else 0)
