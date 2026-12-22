# SPDX-License-Identifier: Apache-2.0
"""Root's record of the scheduled jobs, and schedule.get's view of it.

Root's tick calls `tick` every five minutes; it writes state/scheduled-jobs.json
(paths.scheduled_jobs), root:root 0600, through root_records. When systemd
cannot be read the record still is written, with no jobs and the reason, so
the view says why rather than showing the last answer as current.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from boxmunge import root_records
from boxmunge.paths import BoxPaths
from boxmunge.scheduled_jobs import JOBS, RESULTS, STATES, WHAT, systemd
from boxmunge.traffic_shield import TOO_LARGE, UNEXPECTED, UNREADABLE

VERSION = 1
MAX_JOBS = 64
_REASONS = frozenset({UNREADABLE, TOO_LARGE, UNEXPECTED})
_KINDS = frozenset({"boxmunge", "os"})
_ENTRY = {"unit", "label", "kind", "state", "started_at", "last", "last_trigger_at", "next_at"}
_LAST = {"started_at", "ended_at", "ok", "result", "exit_status"}


class RecordProblem(Exception):
    """The tick wrote its record, but systemd could not be read: worth a log entry."""


def build(read: Callable[[], systemd.Units], now: datetime) -> dict[str, Any]:
    """The record from systemd's answer, or with its reason when it has none."""
    try:
        units = read()
        jobs = [e for e in (systemd.job_state(job, units) for job in JOBS) if e is not None]
        reason = None
    except root_records.SourceError as e:
        jobs, reason, detail = [], e.reason, str(e)
    except ValueError as e:
        jobs, reason, detail = [], UNEXPECTED, f"systemctl show: {e}"
    doc = {"version": VERSION, "written_at": now.isoformat(), "jobs": jobs, "unavailable": reason}
    if reason is not None:
        doc["_detail"] = detail
    return doc


def tick(paths: BoxPaths, *, now: datetime | None = None,
         read: Callable[[], systemd.Units] = systemd.read) -> None:
    """Read systemd and write the record. Raises RecordProblem, after
    writing, when systemd could not be read."""
    doc = build(read, now or datetime.now(timezone.utc))
    detail = doc.pop("_detail", None)
    root_records.write(paths.scheduled_jobs, doc)
    if detail is not None:
        raise RecordProblem(f"the scheduled jobs could not be read ({doc['unavailable']}): {detail}")


def _time(value: Any) -> None:
    if value is not None:
        root_records.stamp(value)


def checked(doc: Any) -> dict[str, Any]:
    """`doc` when it is a record of this version; ValueError otherwise."""
    if set(doc) != {"version", "written_at", "jobs", "unavailable"} or doc["version"] != VERSION:
        raise ValueError("not a scheduled jobs record of this version")
    if doc["unavailable"] is not None and doc["unavailable"] not in _REASONS:
        raise ValueError("unavailable is not a known reason")
    jobs = doc["jobs"]
    if not isinstance(jobs, list) or len(jobs) > MAX_JOBS:
        raise ValueError("jobs is not a list of at most MAX_JOBS")
    for job in jobs:
        if not isinstance(job, dict) or set(job) != _ENTRY:
            raise ValueError("a job is not {unit, label, kind, state, ...}")
        if not all(isinstance(job[k], str) and 0 < len(job[k]) <= 120 for k in ("unit", "label")):
            raise ValueError("a job's unit or label is not short text")
        if job["kind"] not in _KINDS or job["state"] not in STATES:
            raise ValueError("a job's kind or state is not known")
        for key in ("started_at", "last_trigger_at", "next_at"):
            _time(job[key])
        last = job["last"]
        if last is None:
            continue
        if not isinstance(last, dict) or set(last) != _LAST or not isinstance(last["ok"], bool) \
                or last["result"] not in RESULTS:
            raise ValueError("a job's last run is not {started_at, ended_at, ok, result, exit_status}")
        if last["exit_status"] is not None and not root_records.count(last["exit_status"]):
            raise ValueError("an exit status is not a count")
        _time(last["started_at"])
        _time(last["ended_at"])
    return doc


def view(paths: BoxPaths, now: datetime, warn: Callable[[str, str], None]) -> dict[str, Any]:
    """schedule.get's answer: the record's jobs, running first, then by
    next run. A stale record keeps its jobs but says so; `as_of` is when
    root wrote it."""
    doc, reason = root_records.usable(paths.scheduled_jobs, now, checked, WHAT, warn)
    if doc is None:
        return {"as_of": None, "jobs": [], "unavailable": reason}
    jobs = sorted(doc["jobs"], key=lambda j: (j["state"] != "running", j["next_at"] is None,
                                              j["next_at"] and root_records.stamp(j["next_at"]), j["label"]))
    as_of = root_records.stamp(doc["written_at"]).astimezone(timezone.utc)
    return {"as_of": as_of.isoformat(timespec="seconds").replace("+00:00", "Z"),
            "jobs": [_api(j) for j in jobs], "unavailable": reason or doc["unavailable"]}


def _z(value: str | None) -> str | None:
    if value is None:
        return None
    return root_records.stamp(value).astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _api(job: dict[str, Any]) -> dict[str, Any]:
    last = job["last"]
    return {**job, **{k: _z(job[k]) for k in ("started_at", "last_trigger_at", "next_at")},
            "last": None if last is None else {**last, "started_at": _z(last["started_at"]),
                                               "ended_at": _z(last["ended_at"])}}
