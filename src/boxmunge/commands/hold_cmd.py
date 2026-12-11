# SPDX-License-Identifier: Apache-2.0
"""hold start|list|renew|end: preservation holds (boxmunge.holds), root only.

Operator tier: run by the supervisor user through sudo, never by the deploy
shell (not in shell.ALLOWED_COMMANDS), because a hold's reason and scope may
concern a project's owner. Each start, renewal and end is audited before the
record changes (holds.actions). Exit 1 when anything did not happen as asked.
"""
from __future__ import annotations

import json
import shlex
import sys
from datetime import datetime, timezone
from typing import NoReturn

from boxmunge.commands.argv import Args, parse_args, usage_error
from boxmunge.commands.confirm import confirm
from boxmunge.fs_walk import running_as_root
from boxmunge.holds import actions, report, store
from boxmunge.holds.model import (
    HoldError, check_reason, parse_sources,
)
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name

COMMAND = "hold"
_MAX_WORDS = 300
# Each subcommand's arguments, parsed (and refused, exit 2) before anything else.
_SPECS: dict[str, dict] = {
    "start": {"options": {"--project", "--sources"}, "min_positional": 1,
              "max_positional": _MAX_WORDS},
    "list": {"flags": {"--json"}},
    "renew": {"min_positional": 1, "max_positional": 1},
    "end": {"flags": {"--yes"}, "min_positional": 1, "max_positional": 1},
}


def _fail(message: str) -> NoReturn:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)


def _start(paths: BoxPaths, parsed: Args) -> int:
    from boxmunge.log_bounds.apply import LockUnavailable, bounds_lock
    from boxmunge.log_bounds.hold_apply import apply_hold_configs
    try:
        reason = check_reason(" ".join(parsed.positional))
        project = parsed.get("--project")
        if project is not None:
            try:
                validate_project_name(project, paths=paths)
            except InvalidProjectName:
                raise HoldError(f"--project {project!r} is not a project a hold can name: it belongs to "
                                "a platform service, a staging copy or no registered project. Use the "
                                "existing project's name from project-list, or omit --project for a "
                                "box-wide hold.") from None
        sources = parse_sources(parsed.get("--sources"), project)
        who = actions.operator()
    except HoldError as e:
        usage_error(COMMAND, str(e))
    audit_problem = None
    try:
        with bounds_lock(paths, waiting=lambda: print(
                "Waiting for the log retention run to finish (it holds its lock)...",
                file=sys.stderr, flush=True)):
            try:
                hold = actions.start(paths, reason=reason, project=project, sources=sources,
                                     who=who)
            except actions.AuditFailed as e:
                if e.result is None:
                    raise
                hold, audit_problem = e.result, str(e)
            applied = apply_hold_configs(paths)
    except (actions.AuditFailed, store.HoldStateError, LockUnavailable, OSError) as e:
        _fail(f"hold not started: {e}")
    print(f"Hold {hold.id} started ({hold.scope}): keeps {', '.join(hold.sources)}.")
    enforced = tuple(s for s in sources if s != "offsite")
    if "offsite" in sources:
        print("While it is open, off-site expiry (backup-sync) deletes none of its off-site "
              "snapshots; a backup-sync already expiring as it starts may not see it. A "
              "bucket's own lifecycle rule is not stopped by it.")
    if enforced:
        keeps = [text for source, text in (
            ("containers", "that project's container log lines"),
            ("caddy", "its domains' Caddy lines")) if source in enforced]
        scope = (f"; a project hold keeps {' and '.join(keeps)} from age-based scrubbing"
                 if project is not None and keeps else "")
        print(f"While it is open, the log retention run neither removes, rotates nor blanks "
              f"{', '.join(enforced)} files to prune them (--purge-now included{scope}), and "
              f"boxmunge's settings for journald and CrowdSec, where held and applied "
              f"without an error below, stop deleting by age. Size and count caps, and the "
              f"limits named below, still apply, so the oldest lines can still go:")
        for cap in report.cap_lines(paths, enforced):
            print(f"  {cap}")
    print(f"Renew it within 90 days: sudo boxmunge-server hold renew {hold.id}. "
          f"End it: sudo boxmunge-server hold end {hold.id}.")
    status = _report_applied(applied)
    if audit_problem is not None:
        print(f"ERROR: {audit_problem}", file=sys.stderr)
        return 1
    return status


def _report_applied(applied) -> int:
    if applied.refused is not None:
        print(f"ERROR: the hold is recorded, but its journald and CrowdSec settings were not "
              f"applied: {applied.refused}. Fix that, then run: sudo boxmunge-server "
              f"retention-apply.", file=sys.stderr)
        return 1
    for result in applied.sources:
        for line in result.done:
            print(f"  {result.plan.source}: {line}")
        for note in result.plan.notes:
            print(f"  {result.plan.source}: {note}")
        for problem in result.problems:
            print(f"ERROR: {result.plan.source}: {problem}", file=sys.stderr)
    if applied.problems:
        print("ERROR: the hold is recorded, but the settings above were not all applied. "
              "The daily retention run tries again (a change whose service failed on it, a "
              "week later); to try again now, run: sudo boxmunge-server retention-apply.",
              file=sys.stderr)
        return 1
    return 0


def _list(paths: BoxPaths, parsed: Args) -> int:
    try:
        holds = store.load(paths)
    except store.HoldStateError as e:
        _fail(f"{e}. Until it is fixed the log retention run prunes nothing. Restore the "
              f"file from a backup of upgrade-root, or move it aside to start again (the "
              f"audit log keeps each hold's history)")
    now = datetime.now(timezone.utc)
    if parsed.has("--json"):
        print(json.dumps(report.as_json(holds, now), indent=2))
    else:
        report.print_holds(holds, now)
    return 0


def _change(paths: BoxPaths, kind: str, parsed: Args) -> int:
    try:
        who = actions.operator()
        hold = actions.current(paths, parsed.positional[0])
    except HoldError as e:
        usage_error(COMMAND, str(e))
    except store.HoldStateError as e:
        _fail(str(e))
    now = datetime.now(timezone.utc)
    print(f"  {report.line(hold, now)}\n    reason: {hold.reason}")
    if kind == "end":
        print("Ending it lets the log retention run prune these sources again at its next run "
              "(daily, or now with: sudo boxmunge-server retention-apply). Files past "
              "logging.max_age are then deleted and cannot be brought back.")
        if not parsed.has("--yes") and not confirm(f"{COMMAND} end"):
            return 1
    try:
        changed = (actions.end if kind == "end" else actions.renew)(paths, hold.id, who=who)
    except HoldError as e:
        _fail(str(e))
    except actions.AuditFailed as e:
        _fail(str(e) if e.result is not None else f"hold not changed: {e}")
    except (store.HoldStateError, OSError) as e:
        _fail(f"hold not changed: {e}")
    if kind == "end":
        print(f"Hold {changed.id} ended.")
    else:
        print(f"Hold {changed.id} renewed: renew again by {changed.renew_by():%Y-%m-%d}.")
    return 0


def cmd_hold(args: list[str]) -> None:
    if not args or args[0] not in _SPECS:
        usage_error(COMMAND, f"expected one of: {', '.join(_SPECS)}")
    sub = args[0]
    parsed = parse_args(COMMAND, args[1:], **_SPECS[sub])
    if not running_as_root():
        again = (f": sudo boxmunge-server {shlex.join([COMMAND, *args])}."
                 if all(a.isprintable() for a in args) else ", through sudo.")
        _fail(f"{COMMAND} is the operator's (root only). Run it as the supervisor user"
              f"{again}")
    paths = BoxPaths()
    if sub == "start":
        sys.exit(_start(paths, parsed))
    if sub == "list":
        sys.exit(_list(paths, parsed))
    sys.exit(_change(paths, sub, parsed))
