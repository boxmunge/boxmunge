# SPDX-License-Identifier: Apache-2.0
"""What feeds the usage history, and the process's one recorder.

The metrics sampler hands over each pair of readings (cpu_step) and the
traffic watcher each Caddy step with its host map (traffic_step). A CPU step
counts only when every counter in it moved forward from a reading that had
it: a missing or unreadable source, a counter that went backwards or a
container that started in the step leaves the whole step out, so it adds no
covered seconds either and a window's `covered_s` says what is missing.

Only the API worker records (keep_recording): it alone writes the file. Any
process may read what was last loaded.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from boxmunge.host_metrics import Missing
from boxmunge.host_metrics.usage_history import UsageHistory
from boxmunge.host_metrics.usage_store import FLUSH_EVERY, UsageStore

CpuStep = tuple[float, int, dict[str, int], int]   # seconds, box busy usec, project usec, CPUs


def cpu_step(prev: dict[str, Any], cur: dict[str, Any]) -> CpuStep | None:
    """The CPU time the box and each project used between two readings, or
    None when any counter in the step cannot be trusted."""
    dt = cur["t"] - prev["t"]
    before, after = prev["cpu"], cur["cpu"]
    if dt <= 0 or isinstance(before, Missing) or isinstance(after, Missing):
        return None
    busy, total = after[0] - before[0], after[1] - before[1]
    if busy < 0 or total <= 0:
        return None
    earlier, now = prev["projects"], cur["projects"]
    if isinstance(earlier, Missing) or isinstance(now, Missing):
        return None
    projects: dict[str, int] = {}
    for name, containers in now.items():
        if not containers:
            continue
        then = earlier.get(name, {})
        usec = 0
        for cid, counters in containers.items():
            if cid not in then:
                return None                                   # started in this step
            a, b = then[cid]["cpu_usec"], counters["cpu_usec"]
            if isinstance(a, Missing) or isinstance(b, Missing) or b < a:
                return None
            usec += b - a
        projects[name] = usec
    cpus = after[2]
    # Jiffies give the busy share; the step's wall time gives the seconds.
    return dt, round(busy / total * cpus * dt * 1e6), projects, cpus


def traffic_step(steps: dict[str, tuple[int, ...]], mapped: dict[str, list[str]]
                 ) -> tuple[dict[str, tuple[int, int]], tuple[int, int]]:
    """(requests, bytes out) per project and for every other host."""
    from boxmunge.traffic_shield.traffic import BYTES_OUT, REQUESTS
    owner = {host: project for project, hosts in mapped.items() for host in hosts}
    projects: dict[str, tuple[int, int]] = {}
    other = (0, 0)
    for host, step in steps.items():
        sent = (step[REQUESTS], step[BYTES_OUT])
        project = owner.get(host)
        if project is None:
            other = (other[0] + sent[0], other[1] + sent[1])
        else:
            was = projects.get(project, (0, 0))
            projects[project] = (was[0] + sent[0], was[1] + sent[1])
    return projects, other


class UsageRecorder:
    def __init__(self, store: UsageStore, *, wall: Callable[[], float] = time.time,
                 flush_every: float = FLUSH_EVERY) -> None:
        self._store, self._wall, self._every = store, wall, flush_every
        loaded = store.load(lambda doc: UsageHistory.from_document(doc, wall=wall))
        self.history: UsageHistory = loaded or UsageHistory(wall=wall)
        self.recording = False
        self._lock, self._write_lock = threading.Lock(), threading.Lock()
        self._flushed_at = wall()

    def on_reading(self, prev: dict[str, Any], cur: dict[str, Any]) -> None:
        """The sampler's listener: one pair of readings."""
        step = cpu_step(prev, cur)
        if step is not None:
            self.history.record_cpu(*step)
        self._flush_if_due()

    def on_traffic(self, dt: float, steps: dict[str, tuple[int, ...]], mapped: dict[str, list[str]]) -> None:
        """The watcher's listener: one Caddy step and the host map it was taken with."""
        projects, other = traffic_step(steps, mapped)
        self.history.record_traffic(dt, projects, other)
        self._flush_if_due()

    def _flush_if_due(self) -> None:
        with self._lock:
            now = self._wall()
            if now - self._flushed_at < self._every:
                return
            self._flushed_at = now
        self.flush()

    def flush(self) -> None:
        """Write the history now, if this process records it; a failure is
        logged by the store and retried at the next flush."""
        if not self.recording:
            return
        with self._write_lock:
            self._store.save(self.history.document())


def keep_recording(recorder: UsageRecorder, sampler: Any, watcher: Any) -> None:
    """Record from *sampler* and *watcher* for the process's life, both kept running."""
    recorder.recording = True
    sampler.listen(recorder.on_reading)
    sampler.keep_running()
    watcher.keep_running(recorder.on_traffic)


def _recorder(key: str, paths: Any) -> UsageRecorder:
    from boxmunge.host_metrics.sampler import shared
    from boxmunge.log import log_error
    return shared((key, str(paths.root)), lambda: UsageRecorder(
        UsageStore(paths.usage_history, report=lambda message: log_error("usage", message, paths))))


def live_usage(paths: Any) -> UsageRecorder:
    return _recorder("usage", paths)


def fixture_usage(paths: Any) -> UsageRecorder:
    return _recorder("usage-fixture", paths)
