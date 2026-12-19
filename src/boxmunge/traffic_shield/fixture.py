# SPDX-License-Identifier: Apache-2.0
"""Dev fixture sources: smooth synthetic Caddy counters per registered
project and a fixed day of CrowdSec alerts, through the real watcher, so a
dashboard has moving traffic charts and a populated shield."""
from __future__ import annotations

import math
import time
from collections.abc import Callable
from typing import Any

from boxmunge.traffic_shield.caddy_metrics import BOUNDS, HostCounters, Scrape

_SCENARIOS = (("crowdsecurity/ssh-bf", 9), ("crowdsecurity/http-probing", 5),
              ("crowdsecurity/http-sensitive-files", 3), ("crowdsecurity/ssh-slow-bf", 2))
# Share of requests finishing within each bound (Caddy's default buckets).
_SPREAD = (0.2, 0.45, 0.7, 0.85, 0.93, 0.97, 0.985, 0.995, 0.998, 0.999, 1.0)


class FixtureSources:
    def __init__(self, paths: Any, clock: Callable[[], float] = time.monotonic) -> None:
        self._paths, self._clock = paths, clock
        self._totals: dict[str, float] = {}
        self._last: float | None = None

    def _names(self) -> list[str]:
        from boxmunge.project_registry import load_registered_projects
        return sorted(load_registered_projects(self._paths))

    def projects(self) -> dict[str, list[str]]:
        return {name: [f"{name}.example.test"] for name in self._names()}

    def scrape(self) -> Scrape:
        now = self._clock()
        dt, self._last = (0.0 if self._last is None else now - self._last), now
        hosts = {}
        for index, name in enumerate(self._names()):
            rate = 2 + 6 * (0.5 + 0.5 * math.sin(now / (37 + 11 * index) + index))
            total = self._totals[name] = self._totals.get(name, 0.0) + rate * dt
            count = int(total)
            hosts[f"{name}.example.test"] = HostCounters(
                requests=count, classes=[int(count * 0.9), int(count * 0.05), int(count * 0.04), int(count * 0.01)],
                bytes_out=count * (9000 + 3000 * index), buckets=[int(count * s) for s in _SPREAD[:len(BOUNDS)]])
        return Scrape(reload=1.0, hosts=hosts)

    def shield(self, now: float) -> dict[str, Any]:
        alerts = []
        for scenario, count in _SCENARIOS:
            for i in range(count):
                at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 1800 * (i + 1)))
                value = f"192.0.2.{len(alerts) + 1}"
                alerts.append({"scenario": scenario, "created_at": at,
                               "source": {"value": value, "ip": value, "cn": "ZZ", "as_name": "Documentation net"},
                               "decisions": [{"type": "ban", "value": value, "scope": "Ip", "origin": "crowdsec",
                                              "until": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + 3600))}]})
        return {"bans": alerts[:4], "alerts": alerts, "passkeys": {"count": 1, "since": now - 86400}}
