# SPDX-License-Identifier: Apache-2.0
"""What rehearsals have shown, one record per project
(state/recovery/<project>.json).

`last` is the latest attempt, whatever it came to. Only a run of the newest
off-site snapshot, or one that ended before a snapshot was chosen, moves the
rest, as an older one says nothing of the newest: `last_pass` moves on a pass
and keeps what it covered; `failure` stands from a failed or missing result
until the next pass; `tried_at` is the project's last turn; `not_run` counts
the results in a row that showed nothing. Written only by
the holder of the run lock. A record that is damaged raises StateError: it
never reads as "never rehearsed". It holds up its own project alone: what
goes over all projects passes it by, and `health` names it.
"""
from __future__ import annotations

import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge.backup_evidence import deployed_projects, project_evidence
from boxmunge.backup_standing import keeps_backups, plugin_with_data
from boxmunge.fleet import PROJECT_INPUT_ERRORS
from boxmunge.fs_nofollow import unlink_nofollow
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


def put_back(paths: BoxPaths, project: str, record: dict[str, Any]) -> None:
    """Undo `begin` for a run that was refused: *record* is what was there."""
    path = paths.project_recovery_state(project)
    if record:
        write_state(path, record)
    else:
        unlink_nofollow(path, missing_ok=True)


def older(result: dict[str, Any]) -> bool:
    """Whether the run took a snapshot that is not the newest off-site."""
    return "snapshot" in result and not result["snapshot"]["newest"]


def finish(paths: BoxPaths, project: str, result: dict[str, Any]) -> dict[str, Any]:
    """Record a run's result, and return the whole record."""
    record = load(paths, project)
    record.pop("running", None)
    outcome = result["outcome"]
    result = {**result, "at": now().isoformat(), "reason": line(result["reason"], REASON_LIMIT)}
    record["last"] = result
    if older(result):
        write_state(paths.project_recovery_state(project), record)
        return record
    if outcome != SKIPPED:
        record["tried_at"] = result["at"]   # whose turn is next goes by this
    if outcome == PASSED:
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
    """The projects marked so. A damaged record shows no mark: `health`
    reports it, and it must not keep the others' runs from being closed."""
    marked = []
    for project in deployed_projects(paths):
        try:
            running = load(paths, project).get("running")
        except StateError:
            continue
        if running:
            marked.append(project)
    return marked


def close_interrupted(paths: BoxPaths, project: str) -> None:
    """Record the project's run that died without a word (a kill, a power
    cut), if there is one. The caller holds the run lock, so nothing marked
    running still is. Raises StateError."""
    running = load(paths, project).get("running")
    if running:
        finish(paths, project, {
            "outcome": COULD_NOT_RUN, "cause": "interrupted", "trigger": running["trigger"],
            "reason": f"the run started at {running['at']} was stopped before it finished"})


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

def rotation(paths: BoxPaths,
             only: tuple[str, ...] | None = None) -> tuple[list[str], dict[str, str]]:
    """The projects the weekly run takes, the one tried longest ago first:
    those that keep backups, have one off-site and are not turned off, plugins
    aside (`can_rehearse`). And those passed by because a record of theirs is damaged, each with the error, which
    names the file. With *only*, those among them, and no other's record is
    read. Raises StateError for the switch's own file."""
    order, damaged = [], {}
    off = switch.load(paths).off
    for project in deployed_projects(paths):
        if only is not None and project not in only:
            continue
        try:
            record = load(paths, project)
            if (project not in off and project_evidence(paths, project).copied
                    and can_rehearse(paths, project)):
                order.append((record.get("tried_at") or "", project))
        except StateError as e:
            damaged[project] = str(e)
    return [project for _tried, project in sorted(order)], damaged


def can_rehearse(paths: BoxPaths, project: str) -> bool:
    """Whether the project keeps backups its own restore command puts back; a
    plugin's data has no such command. One whose manifest cannot be read
    keeps its turn: it has a backup."""
    try:
        return keeps_backups(paths, project) and not plugin_with_data(paths, project)
    except PROJECT_INPUT_ERRORS:
        return True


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
