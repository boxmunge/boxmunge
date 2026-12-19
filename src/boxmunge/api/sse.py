# SPDX-License-Identifier: Apache-2.0
"""Bounded, authorized SSE streams over apid's existing Unix transport.

Job streams replay durable events by sequence; fleet streams send current
snapshots, not a historical change journal. `/v1/events?metrics=1` also sends
each new live metrics sample (metrics_feed). Fleet and job reads go through invoke on every refresh. Approval changes
use kernel notifications; they never depend on snapshot refresh timers.

With apid's live state (api/live_state) a fleet stream polls nothing: it
re-reads the shared cache (through invoke, so admission and per-caller
filtering still apply) when the collector's version moves, and every
LIVE_RECHECK seconds so a section going stale is pushed. A reconnect's first
frames come from the cache too. Until health's first pass ends, a new stream
sends its snapshot with health null and `pending: ["health"]`, then the full one.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any
from urllib.parse import urlsplit

from boxmunge.api import API_VERSION
from boxmunge.api.jobs import JOB_ID_PATTERN, TERMINAL_STATES
from boxmunge.api.result import ActionError, ErrorCode

MAX_STREAMS = 4
MAX_DURATION = 60.0
POLL_INTERVAL = 1.0
FLEET_POLL_INTERVAL = 5.0
LIVE_RECHECK = 10.0
LIVE_WAKE = 0.5
# Ages are not changes: a stream pushes only when the content moved.
_AGES = ("collected_at", "checked_at")
HEARTBEAT_INTERVAL = 10.0
WRITE_TIMEOUT = 2.0
RETRY_MS = 2000
METRICS_QUERY = "metrics=1"
_JOB = re.compile(rf"/v1/jobs/({JOB_ID_PATTERN})/events")
_CURSOR = re.compile(r"0|[1-9][0-9]{0,15}")
Read = Callable[[str, dict[str, Any]], dict[str, Any]]


def is_stream(target: str) -> bool:
    path = urlsplit(target).path
    return path == "/v1/events" or path.startswith("/v1/jobs/") and path.endswith("/events")


def cursor(values: list[str] | None) -> int:
    if not values:
        return 0
    if len(values) != 1 or not _CURSOR.fullmatch(values[0]) or int(values[0]) > 2**53 - 1:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          "Last-Event-ID must be one nonnegative sequence number; "
                          "reopen the job stream without that header to start again.")
    return int(values[0])


def frame(event: str, data: Any, identifier: int | str | None = None) -> bytes:
    # event/id are server-derived constants, integers or a SHA256 hex digest.
    payload = json.dumps({"api_version": API_VERSION, "ok": event != "api_error",
                          "error" if event == "api_error" else "data": data},
                         separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    header = f"id: {identifier}\n" if identifier is not None else ""
    return f"{header}event: {event}\ndata: {payload}\n\n".encode()


def parse_target(target: str) -> tuple[str | None, bool]:
    """(job id or None for the fleet stream, whether metrics were asked for).
    Checked before any watcher or subscription is made for the stream."""
    parsed = urlsplit(target)
    wants_metrics = parsed.path == "/v1/events" and parsed.query == METRICS_QUERY
    if parsed.query and not wants_metrics or parsed.fragment:
        raise ActionError(ErrorCode.INVALID_PARAMS,
                          f"Event streams take no query parameters except {METRICS_QUERY} on /v1/events; "
                          "use Last-Event-ID for a job resume.")
    match = _JOB.fullmatch(parsed.path)
    if match is None and parsed.path != "/v1/events":
        raise ActionError(ErrorCode.NOT_FOUND,
                          "Unknown event stream. Use /v1/events or /v1/jobs/<id>/events.")
    return (match[1] if match else None), wants_metrics


class EventStream:
    def __init__(self, target: str, last_ids: list[str] | None, read: Read, *, approvals=None, approval_watch=None, app_events=None, live=None) -> None:
        job_id, wants_metrics = parse_target(target)
        self.live = live if job_id is None else None
        self.subscription = self.live.subscribe() if self.live is not None else None
        self.seen = self.live.version if self.live is not None else None
        self.read, self.job_id = read, job_id
        self.after = cursor(last_ids) if self.job_id else 0
        self.app_events = app_events
        self.approvals = approvals
        self.approval_watch = approval_watch
        self.approval_states = {}
        self.fingerprint: str | None = None
        self.metrics = None
        try:
            self.initial = self._poll(initial=True) + self._approval_events()
            if wants_metrics:
                from boxmunge.api.metrics_feed import MetricsFeed
                self.metrics = MetricsFeed(read)
                self.initial += self.metrics.initial
            if self.app_events is not None:
                self.initial += self.app_events.poll()
        except BaseException:
            self.close()
            raise

    def _poll(self, *, initial: bool = False) -> list[bytes]:
        if self.job_id is None:
            if self.app_events is not None and not initial:
                self.app_events.refresh()
            if self.live is not None:
                self.seen = self.live.version
            health = (self.read("health.get", {}) if self.live is None or self.live.ready("health")
                      else None)
            data = {"status": self.read("status.get", {}), "health": health,
                    "jobs": self.read("jobs.list", {"limit": 12})}
            identity = hashlib.sha256(json.dumps(_without_ages(data), sort_keys=True, separators=(",", ":"),
                                                 allow_nan=False).encode()).hexdigest()
            result = []
            if self.fingerprint != identity:
                self.fingerprint = identity
                if self.live is not None:
                    data["version"] = self.seen
                    if health is None:
                        data["pending"] = ["health"]
                result.append(frame("snapshot", data, identity if self.app_events is None else None))
            return result
        job = self.read("job.get", {"id": self.job_id})
        events = self.read("job.events", {"id": self.job_id, "after": 0 if initial else self.after})["events"]
        if initial and self.after > max((event["seq"] for event in events), default=0):
            raise ActionError(ErrorCode.INVALID_PARAMS,
                              "Last-Event-ID is ahead of this job's event log; reopen without it.")
        result = []
        expected = 0 if initial else self.after
        for event in events:
            if event["seq"] != expected + 1:
                raise ActionError(ErrorCode.FAILED,
                                  "The job event log has a sequence gap or duplicate. Inspect job show before reconnecting.")
            expected = event["seq"]
            if event["seq"] > self.after:
                result.append(frame("job", {"id": self.job_id, "event": event}, event["seq"]))
                self.after = event["seq"]
        if job["state"] in TERMINAL_STATES:
            # The terminal record is authoritative: a worker can die
            # between finishing it and appending its final state event.
            result.append(frame("complete", job))
            self.done = True
        return result

    def _approval_events(self):
        if self.job_id is not None or self.approvals is None:
            return []
        states = {state["approval_id"]: state for state in self.approvals()["approvals"]}
        result = [frame("approval", state) for identifier, state in states.items()
                  if self.approval_states.get(identifier) != state]
        for identifier in self.approval_states.keys() - states.keys():
            result.append(frame("approval", {**self.approval_states[identifier], "status": "unavailable"}))
        self.approval_states = states
        return result

    def close(self):
        if getattr(self, "subscription", None) is not None:
            self.subscription.close()
            self.subscription = None
        if getattr(self, "app_events", None) is not None:
            self.app_events.close()
            self.app_events = None
        if self.approval_watch is not None:
            self.approval_watch.close()
            self.approval_watch = None

    def frames(self, stopping: threading.Event) -> Iterator[bytes]:
        try:
            yield f"retry: {RETRY_MS}\n: connected\n\n".encode()
            yield from self.initial
            start = heartbeat = time.monotonic()
            interval = (POLL_INTERVAL if self.job_id is not None else
                        FLEET_POLL_INTERVAL if self.live is None else LIVE_RECHECK)
            refresh = start + interval
            metrics_due = (start + self.metrics.interval if self.metrics is not None and not self.metrics.stopped
                           else float("inf"))
            while not getattr(self, "done", False) and not stopping.is_set():
                now = time.monotonic()
                pending = [state["expires"] for state in self.approval_states.values()
                           if state["status"] in {"pending", "approved", "failed"}]
                expiry = now + max(0, min(pending) - time.time()) if pending else start + MAX_DURATION
                wait = max(0, min(refresh, metrics_due, heartbeat + HEARTBEAT_INTERVAL,
                                  start + MAX_DURATION, expiry) - now)
                app_projects = self.app_events is not None and bool(self.app_events.projects)
                if self.approval_watch is None:
                    if app_projects:
                        self.app_events.ready.wait(min(wait, 0.02))
                    elif self.live is not None:
                        self.live.changed(self.seen, min(wait, LIVE_WAKE))
                        if stopping.is_set():
                            return
                    elif stopping.wait(wait):
                        return
                    changed = False
                else:
                    # Bound shutdown latency without reading ceremony state on this timer.
                    changed = self.approval_watch.changed(min(wait, 0.02 if app_projects else 0.2))
                now = time.monotonic()
                if now - start >= MAX_DURATION:
                    yield frame("reconnect", {"reason": "rotation"})
                    return
                if self.app_events is not None:
                    yield from self.app_events.poll()
                if changed or now >= expiry:
                    yield from self._approval_events()
                if now >= refresh or self.live is not None and self.live.version != self.seen:
                    yield from self._poll()
                    refresh = now + interval
                if now >= metrics_due:
                    yield from self.metrics.poll()
                    metrics_due = float("inf") if self.metrics.stopped else now + self.metrics.interval
                if now - heartbeat >= HEARTBEAT_INTERVAL:
                    yield b": heartbeat\n\n"
                    heartbeat = now
        finally:
            self.close()


def _without_ages(data: dict[str, Any]) -> dict[str, Any]:
    """*data* without age fields, so a re-check that found the same is no push."""
    def strip(value):
        if isinstance(value, dict):
            return {k: strip(v) for k, v in value.items() if k not in _AGES}
        if isinstance(value, list):
            return [strip(v) for v in value]
        return value
    return strip(data)
