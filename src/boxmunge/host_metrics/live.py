# SPDX-License-Identifier: Apache-2.0
"""The readers behind LiveHost.metrics (a real box) and FixtureHost.metrics
(a dev fixture, with synthetic counters so a dashboard has moving charts)."""
from __future__ import annotations

import math
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from boxmunge.host_metrics import DailyWarnings, Missing
from boxmunge.host_metrics.cgroups import ContainerMap
from boxmunge.host_metrics.procfs import BoxSources
from boxmunge.host_metrics.samples import BOX_METRICS
from boxmunge.host_metrics.sampler import Sampler, shared
from boxmunge.paths import BoxPaths


class LiveSources:
    """Box and project counters. Neither read waits on Docker (the container
    map refreshes on its own thread), so both are kernel-file reads taken
    milliseconds apart. Every Missing's detail goes to *warn* (key, detail)."""

    def __init__(self, paths: BoxPaths, *, warn: Callable[[str, str], None],
                 proc: Path = Path("/proc"), sys: Path = Path("/sys"), **map_options: Any) -> None:
        from boxmunge.project_registry import load_registered_projects
        self._warn = warn
        self.box = BoxSources(proc, sys)
        self.containers = ContainerMap(lambda: load_registered_projects(paths), warn=warn,
                                       proc=proc, sys=sys, **map_options)

    def read(self) -> dict[str, Any]:
        reading = {**self.box.read(), "projects": self.containers.read()}
        for metric in BOX_METRICS:
            if isinstance(reading[metric], Missing):
                self._warn(metric, reading[metric].detail)
        projects = reading["projects"]
        if isinstance(projects, Missing):
            self._warn("projects", projects.detail)
            return reading
        for project, containers in projects.items():
            for counters in containers.values():
                for value in counters.values():
                    if isinstance(value, Missing):
                        self._warn(f"project {project}", value.detail)
        return reading


def live_sampler(paths: BoxPaths) -> Sampler:
    from boxmunge.log import log_error, log_warning
    warnings = DailyWarnings(lambda message: log_warning("metrics", message, paths))

    def failed(message: str, retry_in: float | None) -> None:
        what = "stopped" if retry_in is None else f"failed; retrying in {retry_in:.0f} s"
        log_error("metrics", f"metrics sampler {what}: {message}", paths)
    return shared(("live", str(paths.root)), lambda: Sampler(
        LiveSources(paths, warn=warnings.warn).read, on_failure=failed))


class FixtureSources:
    """Smooth synthetic counters: one container per registered project."""

    CPUS, MEM_TOTAL, DISK_TOTAL = 4, 8 << 30, 80 << 30

    def __init__(self, paths: BoxPaths, clock: Callable[[], float] = time.monotonic) -> None:
        self._paths, self._clock = paths, clock
        self._totals: dict[str, float] = {}
        self._last: float | None = None

    def _add(self, key: str, rate: float, dt: float) -> int:
        self._totals[key] = self._totals.get(key, 0.0) + rate * dt
        return int(self._totals[key])

    def read(self) -> dict[str, Any]:
        from boxmunge.project_registry import load_registered_projects
        now = self._clock()
        dt, self._last = (0.0 if self._last is None else now - self._last), now
        wave = lambda period, phase=0.0: 0.5 + 0.5 * math.sin(now / period + phase)  # noqa: E731
        projects = {}
        for index, name in enumerate(sorted(load_registered_projects(self._paths))):
            load = wave(17 + index * 5, index)
            projects[name] = {f"fixture-{name}": {
                "cpu_usec": self._add(f"{name}.cpu", 1e6 * (0.05 + 0.4 * load), dt),
                "mem_bytes": int((120 + 80 * index + 30 * load) * (1 << 20)),
                "io": (self._add(f"{name}.r", 2e4 * load, dt), self._add(f"{name}.w", 6e4 * load, dt)),
                "net": (self._add(f"{name}.rx", 3e4 * load, dt), self._add(f"{name}.tx", 9e4 * load, dt)),
            }}
        # Used memory always holds every project's plus the platform's own, as on a real box.
        projects_mem = sum(c["mem_bytes"] for p in projects.values() for c in p.values())
        used = min(int(self.MEM_TOTAL * 0.95), projects_mem + int(self.MEM_TOTAL * (0.18 - 0.05 * wave(41))))
        cpu_total = self._add("cpu.total", 100 * self.CPUS, dt)
        busy = self._add("cpu.busy", 100 * self.CPUS * (0.1 + 0.5 * wave(23)), dt)
        return {
            "cpu": (busy, cpu_total, self.CPUS),
            "memory": (self.MEM_TOTAL, self.MEM_TOTAL - used),          # (total, available)
            "network": (self._add("rx", 2e5 * wave(13), dt), self._add("tx", 6e5 * wave(19, 1), dt)),
            "disk_io": (self._add("dr", 1e5 * wave(29), dt), self._add("dw", 4e5 * wave(31, 2), dt)),
            "disk_space": (int(self.DISK_TOTAL * 0.42), self.DISK_TOTAL),
            "projects": projects,
        }


def fixture_sampler(paths: BoxPaths) -> Sampler:
    return shared(("fixture", str(paths.root)), lambda: Sampler(FixtureSources(paths).read))
