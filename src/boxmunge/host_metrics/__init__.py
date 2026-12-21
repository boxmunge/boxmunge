# SPDX-License-Identifier: Apache-2.0
"""Live box metrics: CPU, memory, network and disk, box-wide and per project.

procfs reads the box's kernel counters, cgroups each project's containers,
samples turns two readings into one sample of rates, and sampler keeps one
shared sampling thread and its ring buffer per process. A source that cannot
be read is a Missing, never a zero: its short, stable `reason` is what
plugins see; its `detail` (paths, container ids, Docker's words) goes only to
the operational log, through DailyWarnings.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

# The reasons plugins see. Stable: a dashboard may match on them.
UNREADABLE = "source unreadable"
NOT_MAPPED = "containers not mapped to projects"
MAPPING = "mapping containers"
NO_PREVIOUS = "no previous reading"
BACKWARDS = "counter went backwards"
NO_CPU_TIME = "no CPU time elapsed"
STARTED = "container started"
NOT_RUNNING = "no running containers"
CPU_COUNT = "CPU count unknown"


@dataclass(frozen=True)
class Missing:
    """A counter that could not be read: a stable reason, and the detail
    for the operational log only."""

    reason: str
    detail: str = ""


class DailyWarnings:
    """Log each key's detail at most once per period (a day by default)."""

    def __init__(self, log: Callable[[str], None], *, period: float = 86400.0,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._log, self._period, self._clock = log, period, clock
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def warn(self, key: str, detail: str) -> None:
        now = self._clock()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self._period:
                return
            self._last[key] = now
        self._log(f"{key}: {detail}")
