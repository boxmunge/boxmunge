# SPDX-License-Identifier: Apache-2.0
"""retention-apply [--dry-run]: bound the box's logs by `logging.max_age` (log_bounds).

Run daily by boxmunge-log-retention.timer and once by every `upgrade
--apply`; an operator runs it after editing the setting, and with --dry-run
before setting it, to see exactly what a run would write, remove, rotate and
restart. Root only (a dry run reads auditd's root-only logs). Exit 1 when a
source could not be bounded or the setting is wrong; each is printed and
logged (a dry run logs nothing)."""
from __future__ import annotations

import sys

from boxmunge.fs_walk import running_as_root
from boxmunge.log_bounds.apply import SETTING, Outcome, run
from boxmunge.log_bounds.plan import describe
from boxmunge.paths import BoxPaths

COMMAND = "retention-apply"


def _head(outcome: Outcome, acted: bool) -> str:
    mode = "dry run, nothing changed: " if outcome.dry_run else ""
    if outcome.max_age is None:
        return (f"{mode}{SETTING} is unset: reverting boxmunge's earlier bounds" if acted
                else f"{mode}{SETTING} is unset")
    return f"{mode}{SETTING} {outcome.max_age}: anything older than " \
           f"{int(outcome.max_age[:-1]) - 1} day(s) goes"


def print_outcome(outcome: Outcome, indent: str = "") -> None:
    """What a dry run would do, or what a run did, per source."""
    if outcome.refused is not None:
        print(f"{indent}ERROR: {SETTING} not applied: {outcome.refused}", file=sys.stderr)
        return
    acted = outcome.planned if outcome.dry_run else outcome.changed
    if not acted and not outcome.problems:
        state = "unset" if outcome.max_age is None else f"{outcome.max_age}, already applied"
        print(f"{indent}{SETTING} {state}: nothing to do.")
        for result in outcome.sources:
            for note in result.plan.notes:
                print(f"{indent}  {result.plan.source}: {note}")
        return
    print(f"{indent}{_head(outcome, acted)}")
    for result in outcome.sources:
        lines = ([describe(a, outcome.cutoff, done=False) for a in result.plan.actions]
                 if outcome.dry_run else result.done)
        if not (lines or result.plan.notes or result.problems):
            continue
        print(f"{indent}  {result.plan.source}:")
        for line in lines:
            print(f"{indent}    {'would ' if outcome.dry_run else ''}{line}")
        for note in result.plan.notes:
            print(f"{indent}    {note}")
        for problem in result.problems:
            print(f"{indent}    ERROR: {problem}", file=sys.stderr)


def cmd_retention_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    dry_run = parse_args(COMMAND, args, flags={"--dry-run"}).has("--dry-run")
    if not running_as_root():
        print(f"ERROR: {COMMAND} reads root-only logs and writes journald's, CrowdSec's and "
              f"auditd's configuration. Run: sudo boxmunge-server {COMMAND}"
              f"{' --dry-run' if dry_run else ''}", file=sys.stderr)
        sys.exit(1)
    outcome = run(BoxPaths(), dry_run=dry_run)
    print_outcome(outcome)
    if not outcome.ok:
        sys.exit(1)
