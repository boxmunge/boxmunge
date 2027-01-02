# SPDX-License-Identifier: Apache-2.0
"""The self-test's stored result (state/self-test.json), and the run lock.

One object, written with write_state under a short lock of its own:

- `result`: the last finished run: outcome, at, step, reason, trigger.
- `restore_failure`: the last result that was a failed restore, kept until a
  run passes, so that a later run that could not start does not hide it.
- `last_pass`: when a run last passed.
- `not_run_count`: could-not-run results in a row.
- `skipped`: the last scheduled run that was skipped: at, reason.
- `running`: the run in progress: at, trigger. A run that was killed leaves it.
- `scheduled`: a scheduled run that has not reached its own end: at, and
  invocation (systemd's id for that start of the service). One stopped on
  the way, between attempts too, leaves it for the health tick to judge.
  `recorded` once the tick has written the result of one the box ended.
- `settled`: the invocation of the last scheduled run whose end is known. A
  start of the service that is neither this nor in `scheduled` ended before
  it could write anything.
- `alerted`: the failure the operator was told of: outcome, since.
- `first_at`: when the box first kept this record, so that a box that never
  passes is noticed, and a new one is not.

A missing file is a box that has not kept one yet. Keys this release does
not know are kept as they are. A file that cannot be read raises StateError:
the runs still go on, and say so; health warns until it is removed.
"""
from __future__ import annotations

import fcntl
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

from boxmunge.fileutil import exclusive_lock
from boxmunge.lock_file import LockFile
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line
from boxmunge.state import StateError, read_state, write_state

PASSED = "passed"
RESTORE_FAILED = "restore_failed"   # the backup or the restore gave the wrong result
COULD_NOT_RUN = "could_not_run"     # the test never got as far as judging them
OUTCOMES = (PASSED, RESTORE_FAILED, COULD_NOT_RUN)

SCHEDULED, MANUAL, UPGRADE = "scheduled", "manual", "upgrade"

REASON_LIMIT = 800
_TIMES = ("last_pass", "first_at")
# The dated entries, each an object with `at` and these texts.
_RESULT = ("outcome", "step", "reason", "trigger")
_DATED = {"result": _RESULT, "restore_failure": _RESULT, "skipped": ("reason",),
          "running": ("trigger",), "scheduled": ("invocation",)}


class AlreadyRunning(Exception):
    """Another self-test holds the run lock."""


@contextmanager
def run_lock(paths: BoxPaths, *, wait: float = 0) -> Iterator[None]:
    """Hold the lock on a whole self-test run, waiting up to `wait` seconds.
    Raises AlreadyRunning if another run still holds it then."""
    with LockFile(paths.self_test_lock) as lock:
        deadline = time.monotonic() + wait
        while not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            left = deadline - time.monotonic()
            if left <= 0:
                raise AlreadyRunning("a self-test is already running; wait for it to finish")
            time.sleep(min(2.0, left))
        yield


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def stamp(at: datetime) -> str:
    return at.isoformat(timespec="seconds")


def load(paths: BoxPaths) -> dict[str, Any]:
    """The record, {} when there is none. Raises StateError for one that is
    not what this module writes."""
    data = read_state(paths.self_test_state)
    try:
        _check(data)
    except (TypeError, ValueError) as e:
        raise StateError(f"State file {paths.self_test_state} is not a self-test record "
                         f"({type(e).__name__}: {e})") from e
    return data


def _check(data: dict[str, Any]) -> None:
    for key in _TIMES:
        if key in data:
            when(data[key])
    for key, texts in _DATED.items():
        if key in data:
            _check_entry(key, data[key], "at", texts)
    if "alerted" in data:
        _check_entry("alerted", data["alerted"], "since", ("outcome",))
    if not isinstance(data.get("settled", ""), str):
        raise TypeError("settled is not text")
    if not isinstance(data.get("not_run_count", 0), int):
        raise TypeError("not_run_count is not a number")


def _check_entry(key: str, entry: Any, time_name: str, texts: tuple[str, ...]) -> None:
    if not isinstance(entry, dict):
        raise TypeError(f"{key} is not an object")
    for name in (time_name, *texts):
        if not isinstance(entry.get(name), str):
            raise TypeError(f"{key}.{name} is not text")
        if name == "outcome" and entry[name] not in OUTCOMES:
            raise ValueError(f"unknown outcome {entry[name]!r}")
    when(entry[time_name])


def when(value: Any) -> datetime:
    """A stored time. Raises TypeError or ValueError for anything else."""
    at = datetime.fromisoformat(value)
    if at.tzinfo is None:
        raise ValueError(f"{value!r} has no time zone")
    return at


def _update(paths: BoxPaths, change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    with exclusive_lock(paths.self_test_record_lock):
        data = load(paths)
        data.setdefault("first_at", stamp(now_utc()))
        change(data)
        write_state(paths.self_test_state, data)
        return data


def begin_watch(paths: BoxPaths) -> None:
    """Start the record on a box that has none, so its age is known."""
    if "first_at" not in load(paths):
        _update(paths, lambda data: None)


def started(paths: BoxPaths, trigger: str) -> None:
    _update(paths, lambda data: data.update(
        running={"at": stamp(now_utc()), "trigger": trigger}))


def finished(paths: BoxPaths, outcome: str, step: str, reason: str, trigger: str,
             *, ran: bool = True) -> None:
    """Keep a result. With ran=False the run never started, so a `running`
    entry is another run's and stays."""
    def change(data: dict[str, Any]) -> None:
        at = stamp(now_utc())
        if ran:
            data.pop("running", None)
        data["result"] = {"outcome": outcome, "at": at, "step": step,
                          "reason": line(reason, REASON_LIMIT), "trigger": trigger}
        data["not_run_count"] = (data.get("not_run_count", 0) + 1
                                 if outcome == COULD_NOT_RUN else 0)
        if outcome == RESTORE_FAILED:
            data["restore_failure"] = data["result"]
        if outcome == PASSED:
            data["last_pass"] = at
            data.pop("restore_failure", None)
    _update(paths, change)


def skipped(paths: BoxPaths, reason: str) -> None:
    """A skip leaves the last result and the last pass as they were."""
    _update(paths, lambda data: data.update(
        skipped={"at": stamp(now_utc()), "reason": line(reason, REASON_LIMIT)}))


def stopped_for_upgrade(paths: BoxPaths, invocation: str) -> None:
    """That scheduled run made way for an upgrade: a skip, not a result."""
    def change(data: dict[str, Any]) -> None:
        data["skipped"] = {"at": stamp(now_utc()),
                           "reason": "stopped because an upgrade or rollback started"}
        data.pop("scheduled", None)
        data["settled"] = invocation
        if data.get("running", {}).get("trigger") == SCHEDULED:
            del data["running"]
    _update(paths, change)


def scheduled_began(paths: BoxPaths, invocation: str) -> None:
    _update(paths, lambda data: data.update(
        scheduled={"at": stamp(now_utc()), "invocation": invocation}))


def scheduled_unwritten(paths: BoxPaths, invocation: str, at: datetime) -> None:
    """Enter a run that ended before it could write its own entry. The entry
    of a run that began meanwhile stays."""
    _update(paths, lambda data: data.setdefault(
        "scheduled", {"at": stamp(at), "invocation": invocation}))


def settle_older(paths: BoxPaths, invocation: str, ended: datetime) -> bool:
    """Whether that start of the service ended before the record began. It is
    then settled: nobody was to be told of it."""
    old = False

    def change(data: dict[str, Any]) -> None:
        nonlocal old
        old = "settled" not in data and ended < when(data["first_at"])
        if old:
            data["settled"] = invocation
    _update(paths, change)
    return old


def ended_by_box(paths: BoxPaths, invocation: str, step: str,
                 reason: str) -> dict[str, str] | None:
    """Keep, once, the result of that `scheduled` run, which the box ended. It
    takes the place of the run's own "interrupted" one, and leaves a verdict
    that run reached, or a later run's result, alone.

    Returns the result to alert, the same at each call: the one kept here, or
    the failed restore that run had found. None after a pass, or once a later
    run's result has taken its place."""
    text = line(reason, REASON_LIMIT)
    alert = None

    def change(data: dict[str, Any]) -> None:
        nonlocal alert
        entry, last = data.get("scheduled", {}), data.get("result")
        if entry.get("invocation") != invocation:
            return
        since = last is not None and when(last["at"]) >= when(entry["at"])
        if since and (last["trigger"], last["outcome"]) == (SCHEDULED, RESTORE_FAILED):
            alert = last
        if entry.get("recorded"):
            if last is not None and (last["step"], last["reason"]) == (step, text):
                alert = last
            return
        entry["recorded"] = True
        if since and (last["trigger"], last["outcome"]) != (SCHEDULED, COULD_NOT_RUN):
            return
        if not (since and last["step"] == "interrupted"):
            data["not_run_count"] = data.get("not_run_count", 0) + 1
        alert = data["result"] = {"outcome": COULD_NOT_RUN, "at": stamp(now_utc()), "step": step,
                                  "reason": text, "trigger": SCHEDULED}
    _update(paths, change)
    return alert


def scheduled_over(paths: BoxPaths, invocation: str) -> None:
    """The end of that scheduled run is known; a later one's entry is left as it is."""
    def change(data: dict[str, Any]) -> None:
        if data.get("scheduled", {}).get("invocation") == invocation:
            del data["scheduled"]
            data["settled"] = invocation
    _update(paths, change)


def alerted(paths: BoxPaths, outcome: str) -> None:
    """The operator was told of `outcome`; one already told keeps its date."""
    def change(data: dict[str, Any]) -> None:
        if data.get("alerted", {}).get("outcome") != outcome:
            data["alerted"] = {"outcome": outcome, "since": stamp(now_utc())}
    _update(paths, change)


def clear_alerted(paths: BoxPaths) -> None:
    _update(paths, lambda data: data.pop("alerted", None))
