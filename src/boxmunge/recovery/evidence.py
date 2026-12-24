# SPDX-License-Identifier: Apache-2.0
"""What rehearsals have shown, one record per project
(state/recovery/<project>.json).

`last` is the latest attempt, whatever it came to. `last_pass` moves on a
pass of the newest off-site snapshot and on nothing else, and keeps what that
pass covered. `failure` stands from a failed or missing result until the next
such pass: that an older snapshot restores says nothing of the newest. Written only by the
holder of the run lock. A record that is damaged raises StateError: it never
reads as "never rehearsed".
"""
from __future__ import annotations

import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge.backup_evidence import deployed_projects, project_evidence
from boxmunge.lock_file import LockFile
from boxmunge.paths import BoxPaths
from boxmunge.recovery import (
    COULD_NOT_RUN, DEFERRED, FAILED, MISSING, OUTCOMES, PASSED, SKIPPED, switch,
)
from boxmunge.safe_text import line
from boxmunge.state import StateError, read_state, write_state

SCHEDULED, MANUAL = "scheduled", "manual"
REASON_LIMIT = 800
# What a check came to.
PASS, FAIL, NOT_RUN = "pass", "fail", "could_not_run"
# What a run covered: the project's smoke tests, or no more than the restore.
WITH_CHECKS, RESTORE_ONLY = "restore_and_checks", "restore_only"


class AlreadyRunning(Exception):
    """Another rehearsal is going: one at a time on a box."""


@contextmanager
def run_lock(paths: BoxPaths) -> Iterator[None]:
    with LockFile(paths.rehearsal_lock) as lock:
        if not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            raise AlreadyRunning("another rehearsal is running; try again when it is done")
        yield


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _bad(paths: BoxPaths, project: str, what: str) -> StateError:
    return StateError(f"{paths.project_recovery_state(project)}: {what}")


def load(paths: BoxPaths, project: str) -> dict[str, Any]:
    """The record, empty for a project never rehearsed. Raises StateError."""
    record = read_state(paths.project_recovery_state(project))
    try:
        for key in ("last", "last_pass", "failure", "running"):
            if record.get(key) is not None:
                at = datetime.fromisoformat(record[key]["at"])
                if at.tzinfo is None:
                    raise ValueError(f"{key} has a time without a zone")
        if record.get("last") and record["last"]["outcome"] not in OUTCOMES:
            raise ValueError(f"unknown outcome {record['last']['outcome']!r}")
        int(record.get("not_run", 0))
    except (KeyError, TypeError, ValueError) as e:
        raise _bad(paths, project, f"not a rehearsal record ({e!r})") from e
    return record


def begin(paths: BoxPaths, project: str, trigger: str) -> None:
    record = load(paths, project)
    record.setdefault("first_at", now().isoformat())
    record["running"] = {"at": now().isoformat(), "trigger": trigger}
    write_state(paths.project_recovery_state(project), record)


def finish(paths: BoxPaths, project: str, result: dict[str, Any]) -> dict[str, Any]:
    """Record a run's result, and return the whole record."""
    record = load(paths, project)
    record.pop("running", None)
    outcome = result["outcome"]
    result = {**result, "at": now().isoformat(), "reason": line(result["reason"], REASON_LIMIT)}
    record["last"] = result
    if outcome != SKIPPED:
        record["tried_at"] = result["at"]   # whose turn is next goes by this
    if outcome == PASSED and result["snapshot"]["newest"]:
        record["last_pass"] = {k: result[k] for k in ("at", "snapshot", "coverage")}
        record.pop("failure", None)
    elif outcome in (FAILED, MISSING):
        known = record.get("failure") or {"at": result["at"], "alerted": False}
        record["failure"] = {**known, **{k: result[k] for k in ("outcome", "cause", "reason")}}
    if outcome in (COULD_NOT_RUN, DEFERRED):
        record["not_run"] = record.get("not_run", 0) + 1
    elif outcome != SKIPPED:
        record["not_run"] = 0
    write_state(paths.project_recovery_state(project), record)
    return record


def alerted(paths: BoxPaths, project: str) -> None:
    """A channel took the alert about the standing failure."""
    record = load(paths, project)
    record["failure"]["alerted"] = True
    write_state(paths.project_recovery_state(project), record)


def marked_running(paths: BoxPaths) -> list[str]:
    return [p for p in deployed_projects(paths) if load(paths, p).get("running")]


def close_interrupted(paths: BoxPaths) -> list[str]:
    """Record the runs that died without a word (a kill, a power cut). The
    caller holds the run lock, so nothing marked running still is."""
    closed = marked_running(paths)
    for project in closed:
        running = load(paths, project)["running"]
        finish(paths, project, {
            "outcome": COULD_NOT_RUN, "cause": "interrupted", "trigger": running["trigger"],
            "reason": f"the run started at {running['at']} was stopped before it finished"})
    return closed


def passed_line(record: dict[str, Any]) -> str | None:
    """What the last pass showed, in a few words; None without one."""
    done = record.get("last_pass")
    if not done:
        return None
    text = f"restored on {done['at'][:10]} from the backup of {done['snapshot']['at'][:10]}"
    if done["coverage"] == RESTORE_ONLY:
        return f"{text} (the app has no checks, so nothing more was shown)"
    return f"{text}, and its checks passed"


# -- the weekly schedule ------------------------------------------------------

def rotation(paths: BoxPaths, only: tuple[str, ...] | None = None) -> list[str]:
    """The projects the weekly run takes, the one tried longest ago first:
    those with an off-site backup that are not turned off. With *only*, those
    among them, and no other's record is read. Raises StateError."""
    order = []
    off = switch.load(paths).off
    for project in deployed_projects(paths):
        if only is not None and project not in only:
            continue
        if project not in off and project_evidence(paths, project).synced_at is not None:
            order.append((load(paths, project).get("tried_at") or "", project))
    return [project for _tried, project in sorted(order)]


def switched_on(paths: BoxPaths) -> int:
    """How many deployed projects the weekly run is on for, with an off-site
    backup or not. Raises StateError."""
    off = switch.load(paths).off
    return sum(p not in off for p in deployed_projects(paths))


def left_out(paths: BoxPaths) -> list[str]:
    """The deployed projects the weekly run is off for. Raises StateError."""
    off = switch.load(paths).off
    return sorted(p for p in deployed_projects(paths) if p in off)


def stale_after(projects: int) -> timedelta:
    """A project's turn comes round every `projects` weeks; two weeks on top
    allow for one missed run (21 days for a single project)."""
    return timedelta(days=7 * max(projects, 1) + 14)
