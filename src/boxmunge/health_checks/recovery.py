# SPDX-License-Identifier: Apache-2.0
"""The recovery rehearsals' row: what the off-site backups were shown to do.

A warning at most: an error on two judged runs after an upgrade rolls the
platform back, and this row says nothing about the release that runs.
"""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.config import ConfigError, read_config
from boxmunge.recovery import cleanup, evidence, switch
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "recovery-rehearsal"
REPEATED = 2   # results in a row that showed nothing: worth a look from here


def check_recovery(paths: BoxPaths, *, now: datetime | None = None) -> HealthCheck:
    return summary(paths, now=now) or HealthCheck(NAME, "ok", "no off-site backup to rehearse")


def summary(paths: BoxPaths, *, now: datetime | None = None,
            projects: tuple[str, ...] | None = None) -> HealthCheck | None:
    """The row, or None with no off-site backup to rehearse. For *projects*
    only, it reads no other project's record and says nothing about one."""
    try:
        if not read_config(paths)[0].get("backup_remote"):
            return None
        turns, damaged = evidence.rotation(paths, projects)
        problems, passed = _projects(paths, now or evidence.now(), projects, turns)
        # Only the owner can mend a file, so only the owner's row names it.
        problems += [f"{e}. Remove a damaged file; the next rehearsal or backup of {p} writes "
                     f"it again" if projects is None else
                     f"{p}: its record cannot be read; the box's owner sees why in "
                     f"`boxmunge health`" for p, e in sorted(damaged.items())]
        if projects is None:
            problems += _left_over(paths)
        scheduled = switch.load(paths).on
        left_out = _left_out(paths, projects, damaged)
    except ConfigError:
        return HealthCheck(NAME, "ok", "not assessed: the host config cannot be loaded "
                                       "(host-config reports it)")
    except (StateError, OSError) as e:
        if projects is not None:
            return HealthCheck(NAME, "warn", "the rehearsals' records cannot be read; the box's "
                                             "owner sees why in `boxmunge health`")
        return HealthCheck(NAME, "warn", f"the rehearsals' records cannot be read: {e}. Remove "
                                         f"a damaged file")
    if problems:
        return HealthCheck(NAME, "warn", "; ".join(problems + left_out))
    shown = "; ".join(passed + left_out) or "no rehearsal of the newest backup has passed yet"
    return HealthCheck(NAME, "ok", shown if scheduled
                       else f"{shown}; the weekly rehearsal is off")


def _projects(paths: BoxPaths, now: datetime, only: tuple[str, ...] | None,
              turns: list[str]) -> tuple[list[str], list[str]]:
    problems, passed = [], []
    # Without the others' records, each project the weekly run is on for
    # counts as having a turn: the limit is then never the shorter one.
    waiting = len(turns) if only is None else evidence.switched_on(paths)
    limit = evidence.stale_after(waiting) if switch.load(paths).on else None
    for project in sorted(turns):
        record = evidence.load(paths, project)
        good = evidence.passed_line(record)
        if record.get("failure"):
            f = record["failure"]
            problems.append(f"{project}: {f['reason']} ({f['at'][:10]}; {good or 'no pass yet'}); "
                            f"run `boxmunge rehearse {project}` to try again")
        elif record.get("not_run", 0) >= REPEATED:
            # An older snapshot's result is not one of them, and gives no reason for them.
            why = "" if evidence.older(record["last"]) else f": {record['last']['reason']}"
            problems.append(f"{project}: could not be rehearsed {record['not_run']} times in a "
                            f"row{why}")
        elif limit is not None and _stale(record, now, limit):
            problems.append(f"{project}: no rehearsal has passed since {_since(record)[:10]}")
        elif good:
            passed.append(f"{project}: {good}")
    return problems, passed


def _left_out(paths: BoxPaths, only: tuple[str, ...] | None,
              damaged: dict[str, str]) -> list[str]:
    """The projects turned off, each with its last result: said, and never a
    warning, as a project can be one no rehearsal can pass."""
    lines = []
    for project in evidence.left_out(paths):
        if only is not None and project not in only:
            continue
        if project in damaged:   # named among the problems
            continue
        last = evidence.load(paths, project).get("last")
        shown = f"last result {last['outcome'].replace('_', ' ')} ({last['at'][:10]})" \
            if last else "never rehearsed"
        lines.append(f"{project}: the weekly rehearsal is off for it; {shown}")
    return lines


def _since(record: dict[str, Any]) -> str | None:
    """The last pass. One never passed is counted from its first attempt:
    before that it is waiting for its turn."""
    return (record.get("last_pass") or {}).get("at") or record.get("first_at")


def _stale(record: dict[str, Any], now: datetime, limit: Any) -> bool:
    since = _since(record)
    return since is not None and now - datetime.fromisoformat(since) > limit


def _left_over(paths: BoxPaths) -> list[str]:
    """A run marks itself before it makes its copy and clears the copy before
    it unmarks, so one that ended between two looks is gone at the second."""
    found = set(cleanup.left_over(paths))
    if not found or evidence.marked_running(paths) \
            or not found.intersection(cleanup.left_over(paths)):
        return []
    return ["an earlier rehearsal's copy is not cleared up yet; the health tick tries again "
            "(its log says what stops it)"]
