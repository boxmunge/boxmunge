# SPDX-License-Identifier: Apache-2.0
"""_retention-apply: bound the box's logs by `logging.max_age` (log_bounds).

Run daily by boxmunge-log-retention.timer and once by every `upgrade
--apply`; an operator runs it after editing the setting. Root only: it writes
journald's, CrowdSec's and auditd's configuration and restarts them when
that changes. Exit 1 when a source could not be bounded or the setting is
wrong; each is printed and logged."""
from __future__ import annotations

import sys

from boxmunge.fs_walk import running_as_root
from boxmunge.log_bounds.apply import SETTING, Outcome, run
from boxmunge.paths import BoxPaths

COMMAND = "_retention-apply"


def print_outcome(outcome: Outcome, indent: str = "") -> None:
    if outcome.refused is not None:
        print(f"{indent}ERROR: {SETTING} not applied: {outcome.refused}", file=sys.stderr)
        return
    if outcome.max_age is None and not outcome.report.done and not outcome.report.problems:
        print(f"{indent}{SETTING} is not set: nothing to bound.")
        return
    head = (f"{SETTING} {outcome.max_age}" if outcome.max_age
            else f"{SETTING} unset: boxmunge's bounds removed")
    print(f"{indent}{head}")
    for line in outcome.report.done:
        print(f"{indent}  {line}")
    if outcome.max_age and not outcome.report.changed:
        print(f"{indent}  already applied; nothing changed")
    for problem in outcome.report.problems:
        print(f"{indent}  ERROR: {problem}", file=sys.stderr)


def cmd_retention_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes journald's, CrowdSec's and auditd's configuration. "
              f"Run: sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    outcome = run(BoxPaths())
    print_outcome(outcome)
    if not outcome.ok:
        sys.exit(1)
