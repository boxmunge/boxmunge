# SPDX-License-Identifier: Apache-2.0
"""retention-apply [--dry-run] [--purge-now [--yes]]: bound the box's logs by `logging.max_age` (log_bounds).

Run daily by boxmunge-log-retention.timer and once by every `upgrade
--apply`; an operator runs it after editing the setting, and with --dry-run
before setting it, to see exactly what a run would write, remove, rotate and
restart. Root only (a dry run reads auditd's root-only logs). Exit 1 when a
source could not be bounded or the setting is wrong; each is printed and
logged (a dry run logs nothing)."""
from __future__ import annotations

import os
import sys

from boxmunge.commands.confirm import confirm
from boxmunge.fs_walk import running_as_root
from boxmunge.log_bounds.apply import SETTING, Outcome, run
from boxmunge.log_bounds.holding import describe_held
from boxmunge.log_bounds.plan import describe, describe_kept
from boxmunge.paths import BoxPaths

COMMAND = "retention-apply"
AUDIT_ACTION = "retention.purge_now"


def _head(outcome: Outcome, acted: bool, preview: bool = False) -> str:
    mode = ("this will delete, if you go on: " if preview else
            "dry run, nothing changed: " if outcome.dry_run else "")
    if outcome.max_age is None:
        return (f"{mode}{SETTING} is unset: reverting boxmunge's earlier bounds" if acted
                else f"{mode}{SETTING} is unset")
    days = int(outcome.max_age[:-1]) - 1
    if outcome.purge:
        return (f"{mode}{SETTING} {outcome.max_age}, --purge-now: every file holding a line "
                f"older than {days} day(s) goes, younger lines in it included (json-file "
                f"logs excepted: their older lines are blanked one by one, as every day)")
    return (f"{mode}{SETTING} {outcome.max_age}: files whose newest line is older than "
            f"{days} day(s) go; in json-file logs, lines that old are blanked in place")


def print_outcome(outcome: Outcome, indent: str = "", *, preview: bool = False,
                  reasons: dict[str, str] | None = None) -> None:
    """What a dry run would do, or what a run did, per source, and the files
    kept past the limit or by a preservation hold (with `reasons`, each
    hold's reason: only for the operator's terminal, never the timer's)."""
    if outcome.refused is not None:
        print(f"{indent}ERROR: {SETTING} not applied: {outcome.refused}", file=sys.stderr)
        return
    acted = outcome.planned if outcome.dry_run else outcome.changed
    kept = any(r.plan.kept or r.plan.held for r in outcome.sources)
    if not acted and not kept and not outcome.problems:
        state = "unset" if outcome.max_age is None else f"{outcome.max_age}, already applied"
        print(f"{indent}{SETTING} {state}: nothing to do.")
        for result in outcome.sources:
            for note in result.plan.notes:
                print(f"{indent}  {result.plan.source}: {note}")
            for warning in result.plan.warnings:
                print(f"{indent}  {result.plan.source}: WARNING: {warning}")
        return
    print(f"{indent}{_head(outcome, acted, preview)}")
    for result in outcome.sources:
        lines = ([describe(a, outcome.cutoff, done=False) for a in result.plan.actions]
                 if outcome.dry_run else result.done)
        if not (lines or result.plan.notes or result.plan.kept or result.plan.held
                or result.problems or result.plan.warnings):
            continue
        print(f"{indent}  {result.plan.source}:")
        for line in lines:
            print(f"{indent}    {'would ' if outcome.dry_run else ''}{line}")
        counts = [(n, what) for n, what in ((result.gone, "already gone"),
                                            (result.new_since_preview, "new since the preview"),
                                            (result.hold_failed, "replaced since planned"),
                                            (result.not_attempted, "not attempted"))
                  if n and not outcome.dry_run]
        if counts:
            print(f"{indent}    ({result.removed} removed, "
                  + ", ".join(f"{n} {what}" for n, what in counts) + ")")
        for kept_file in result.plan.kept:
            print(f"{indent}    {describe_kept(kept_file)}")
        for held in result.plan.held:
            print(f"{indent}    {describe_held(held, reasons)}")
        for note in result.plan.notes:
            print(f"{indent}    {note}")
        for warning in result.plan.warnings:
            print(f"{indent}    WARNING: {warning}")
        for problem in result.problems:
            print(f"{indent}    ERROR: {problem}", file=sys.stderr)


def _reasons(paths: BoxPaths) -> dict[str, str]:
    """Each open hold's reason, for the purge preview (a record that cannot
    be read refuses the run itself, which says why)."""
    from boxmunge.holds.api import HoldSet, HoldStateError
    try:
        return {h.id: h.reason for h in HoldSet.load(paths).holds}
    except (HoldStateError, OSError):
        return {}


def _purge(paths: BoxPaths, yes: bool) -> int:
    """--purge-now: show what goes, ask, record it in the audit log, do it."""
    from boxmunge.api.audit import AuditError, AuditLog, audit_record
    from boxmunge.api.principal import SUPERVISOR_VIA, Principal
    preview = run(paths, dry_run=True, purge=True)
    print_outcome(preview, preview=True, reasons=_reasons(paths))
    if preview.refused is not None:
        return 1
    files = preview.planned_removals
    if not files:
        held = any(r.plan.held for r in preview.sources)
        print(("Nothing to purge: every file holding a line past the limit is kept by a "
               "preservation hold (listed above as held)." if held else
               "Nothing to purge: no file holds a line past the limit.")
              + " (Any other change listed is the daily run's: sudo boxmunge-server "
                "retention-apply.)")
        return 0 if preview.ok else 1
    print("\nThe files listed above are deleted whole, with every line in them, and cannot "
          "be brought back.")
    if not yes and not confirm(f"{COMMAND} --purge-now"):
        return 1
    audit = AuditLog(paths.audit_log, create=False)
    who = Principal.operator(SUPERVISOR_VIA).id
    # The run plans again: files can cross the limit, or journald archive or
    # remove some, between the preview and the run. The accepted record holds
    # the preview's count, the outcome what the run planned and did.
    params = {"max_age": preview.max_age, "sudo_user": os.environ.get("SUDO_USER"),
              "files_previewed": files}
    try:
        audit.append(audit_record(who, AUDIT_ACTION, "accepted", params=params))
    except AuditError as e:
        print(f"ERROR: nothing purged: the audit log could not record it: {e}", file=sys.stderr)
        return 1
    try:
        # Only what the operator saw and confirmed: a file that crossed the
        # limit while the question waited is reported, not removed.
        outcome = run(paths, purge=True, only=preview.removal_idents)
    except BaseException as e:   # the audit log must say it ended, whatever ended it
        try:
            audit.append(audit_record(who, AUDIT_ACTION, "failed", params=params,
                                      message=f"{type(e).__name__}: {e}"))
        except AuditError as again:
            print(f"ERROR: its failure was not recorded in the audit log: {again}",
                  file=sys.stderr)
        if not isinstance(e, Exception):
            raise
        print(f"ERROR: the purge failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    print()
    print_outcome(outcome)
    try:
        done = {**params, "files_planned": outcome.planned_removals,
                "removed": outcome.removed, "lines_blanked": outcome.blanked,
                "already_gone": outcome.already_gone,
                "skipped_new": outcome.new_since_preview, "hold_failed": outcome.hold_failed,
                "not_attempted": outcome.not_attempted}
        audit.append(audit_record(who, AUDIT_ACTION, "succeeded" if outcome.ok else "failed",
                                  params=done, message="; ".join(outcome.problems) or None))
    except AuditError as e:
        print(f"ERROR: the purge ran, but its outcome was not recorded in the audit log: {e}",
              file=sys.stderr)
        return 1
    return 0 if outcome.ok else 1


def cmd_retention_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args, usage_error
    parsed = parse_args(COMMAND, args, flags={"--dry-run", "--purge-now", "--yes"})
    dry_run, purge = parsed.has("--dry-run"), parsed.has("--purge-now")
    if parsed.has("--yes") and (dry_run or not purge):
        usage_error(COMMAND, "--yes goes only with --purge-now (without --dry-run)")
    if not running_as_root():
        print(f"ERROR: {COMMAND} reads root-only logs and writes journald's, CrowdSec's and "
              f"auditd's configuration. Run: sudo boxmunge-server {COMMAND} "
              f"{' '.join(args)}".rstrip(), file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    if purge and not dry_run:
        sys.exit(_purge(paths, parsed.has("--yes")))
    outcome = run(paths, dry_run=dry_run, purge=purge)
    print_outcome(outcome)
    if not outcome.ok:
        sys.exit(1)
