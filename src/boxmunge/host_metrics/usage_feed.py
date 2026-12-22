# SPDX-License-Identifier: Apache-2.0
"""What feeds the usage history, and the process's one recorder.

The metrics sampler hands over each pair of readings (cpu_step) and the
traffic watcher each Caddy step with its host map (traffic_step). A CPU step
counts only when every counter in it moved forward from a reading that had
it: a missing or unreadable source, a counter that went backwards or a
container that started in the step leaves the whole step out, so it adds no
covered seconds either and a window's `covered_s` says what is missing.

Only the API worker (or a dev fixture) records (keep_recording): it alone
loads the file for writing, moves an unusable one aside and writes it, and
answers reads from memory. Any other process answers from the file, read
only and reread whenever it changes; a file it cannot use is UsageUnavailable,
never a history it does not have.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from boxmunge.host_metrics import DailyWarnings, Missing
from boxmunge.host_metrics.usage_history import UsageHistory
from boxmunge.host_metrics.usage_store import FLUSH_EVERY, UsageBusy, UsageStore, UsageUnreadable, Version

Unit = tuple[str, str]                              # (project, environment)
CpuStep = tuple[float, int, dict[Unit, int], int]   # seconds, box busy usec, usec per unit, CPUs


def cpu_step(prev: dict[str, Any], cur: dict[str, Any]) -> CpuStep | None:
    """The CPU time the box and each project's environment used between two
    readings, or None when any counter in the step cannot be trusted."""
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
    projects: dict[Unit, int] = {}
    for env, units in now.items():
        for name, containers in units.items():
            if not containers:
                continue
            then = earlier[env].get(name, {})
            usec = 0
            for cid, counters in containers.items():
                if cid not in then:
                    return None                               # started in this step
                a, b = then[cid]["cpu_usec"], counters["cpu_usec"]
                if isinstance(a, Missing) or isinstance(b, Missing) or b < a:
                    return None
                usec += b - a
            projects[(name, env)] = usec
    cpus = after[2]
    # Jiffies give the busy share; the step's wall time gives the seconds.
    return dt, round(busy / total * cpus * dt * 1e6), projects, cpus


def traffic_step(steps: dict[str, tuple[int, ...]], mapped: dict[Unit, list[str]], platform: frozenset[str]
                 ) -> tuple[dict[Unit, tuple[int, int]], tuple[int, int], tuple[int, int]]:
    """(requests, bytes out) per (project, environment), for boxmunge's own
    *platform* hosts and for every other host."""
    from boxmunge.traffic_shield.traffic import BYTES_OUT, REQUESTS
    owner = {host: unit for unit, hosts in mapped.items() for host in hosts}
    projects: dict[Unit, tuple[int, int]] = {}
    ours = other = (0, 0)
    for host, step in steps.items():
        sent = (step[REQUESTS], step[BYTES_OUT])
        project = owner.get(host)
        if project is None and host in platform:
            ours = (ours[0] + sent[0], ours[1] + sent[1])
        elif project is None:
            other = (other[0] + sent[0], other[1] + sent[1])
        else:
            was = projects.get(project, (0, 0))
            projects[project] = (was[0] + sent[0], was[1] + sent[1])
    return projects, ours, other


class UsageUnavailable(Exception):
    """A non-recording process cannot read the saved history; the message
    (with host paths) is for the operational log only."""


class UsageNotSavedYet(UsageUnavailable):
    """Nothing is wrong: the recorder has not flushed its first history yet."""


class UsageRecorder:
    def __init__(self, store: UsageStore, *, wall: Callable[[], float] = time.time,
                 flush_every: float = FLUSH_EVERY, log: Callable[[str], None] | None = None) -> None:
        self._store, self._wall, self._every = store, wall, flush_every
        self._warnings = DailyWarnings(log or (lambda message: None))
        self.history: UsageHistory | None = None   # set by start(): the recording process's
        self.recording = False
        self._lock, self._write_lock = threading.Lock(), threading.Lock()
        self._flushed_at = wall()
        self._read: tuple[Version, UsageHistory] | None = None

    def _parse(self, doc: Any) -> UsageHistory:
        return UsageHistory.from_document(doc, wall=self._wall)

    def start(self) -> None:
        """Become the process that records: load the file (moving an unusable
        one aside) or start afresh. Before any listener is attached."""
        with self._lock:
            if self.history is None:
                self.history = self._store.load(self._parse) or UsageHistory(wall=self._wall)
                self._flushed_at = self._wall()
            self.recording = True

    def report(self, window: str) -> dict[str, Any]:
        """usage.get's shape: from memory where this process records, else
        from the saved file, reread when it changed."""
        if self.recording:
            return self.history.report(window)  # type: ignore[union-attr]
        return self._saved().report(window)

    def _saved(self) -> UsageHistory:
        version = self._store.version()
        with self._lock:
            if self._read is not None and self._read[0] == version:
                return self._read[1]
            try:
                history = None if version is None else self._store.read(self._parse)
            except UsageBusy as e:
                raise UsageUnavailable(f"{e}; ask again") from e
            except UsageUnreadable as e:
                self._read = None
                self._warnings.warn("usage history", f"cannot be read here: {e}")
                raise UsageUnavailable(str(e)) from e
            if history is None:
                self._read = None
                raise UsageNotSavedYet(f"no usage history saved at {self._store.path} yet")
            self._read = (version, history)
            return history

    def on_reading(self, prev: dict[str, Any], cur: dict[str, Any]) -> None:
        """The sampler's listener: one pair of readings."""
        step = cpu_step(prev, cur)
        if step is not None:
            self.history.record_cpu(*step)  # type: ignore[union-attr]
        self._flush_if_due()

    def on_traffic(self, dt: float, steps: dict[str, tuple[int, ...]], mapped: dict[Unit, list[str]],
                   platform: frozenset[str]) -> None:
        """The watcher's listener: one Caddy step and the host maps it was taken with."""
        projects, ours, other = traffic_step(steps, mapped, platform)
        self.history.record_traffic(dt, projects, ours, other)  # type: ignore[union-attr]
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
            self._store.save(self.history.document())  # type: ignore[union-attr]


def keep_recording(recorder: UsageRecorder, sampler: Any, watcher: Any) -> None:
    """Record from *sampler* and *watcher* for the process's life, both kept running."""
    recorder.start()
    sampler.listen(recorder.on_reading)
    sampler.keep_running()
    watcher.keep_running(recorder.on_traffic)


def _recorder(key: str, paths: Any) -> UsageRecorder:
    from boxmunge.host_metrics.sampler import shared
    from boxmunge.log import log_error
    def log(message: str) -> None:
        log_error("usage", message, paths)
    return shared((key, str(paths.root)), lambda: UsageRecorder(
        UsageStore(paths.usage_history, report=log), log=log))


def live_usage(paths: Any) -> UsageRecorder:
    return _recorder("usage", paths)


def fixture_usage(paths: Any) -> UsageRecorder:
    return _recorder("usage-fixture", paths)
