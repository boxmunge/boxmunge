# SPDX-License-Identifier: Apache-2.0
"""Dev fixture sources: smooth synthetic Caddy counters per registered
project (and its staging site, while up) and a fixed day of CrowdSec alerts and firewall drops, through the real watcher, so a
dashboard has moving traffic charts and a populated shield."""
from __future__ import annotations

import math
import time
from collections.abc import Callable
from typing import Any

from boxmunge.domain_index import PRODUCTION, STAGING, STAGING_PREFIX
from boxmunge.traffic_shield.caddy_metrics import BOUNDS, HostCounters, Scrape

_SCENARIOS = (("crowdsecurity/ssh-bf", 9), ("crowdsecurity/http-probing", 5),
              ("crowdsecurity/http-sensitive-files", 3), ("crowdsecurity/ssh-slow-bf", 2))
# Share of requests finishing within each bound (Caddy's default buckets).
_SPREAD = (0.2, 0.45, 0.7, 0.85, 0.93, 0.97, 0.985, 0.995, 0.998, 0.999, 1.0)
# boxmunge's sign-in host and one that nothing serves (a scanner probing the address).
PLATFORM_HOSTS = frozenset({"auth.example.test"})
_EXTRA = (("auth.example.test", 0.1, 2000), ("192.0.2.200", 0.6, 300))


class FixtureSources:
    def __init__(self, paths: Any, clock: Callable[[], float] = time.monotonic) -> None:
        self._paths, self._clock = paths, clock
        self._totals: dict[str, float] = {}
        self._last: float | None = None

    def _names(self) -> list[str]:
        from boxmunge.project_registry import load_registered_projects
        return sorted(load_registered_projects(self._paths))

    def projects(self) -> dict[tuple[str, str], list[str]]:
        mapped = {}
        for name in self._names():
            mapped[(name, PRODUCTION)] = [f"{name}.example.test"]
            if self._paths.project_staging_caddy_site(name).exists():
                mapped[(name, STAGING)] = [f"{STAGING_PREFIX}{name}.example.test"]
        return mapped

    def platform_hosts(self) -> frozenset[str]:
        return PLATFORM_HOSTS

    def scrape(self) -> Scrape:
        now = self._clock()
        dt, self._last = (0.0 if self._last is None else now - self._last), now
        hosts, order = {}, {name: i for i, name in enumerate(self._names())}
        for (name, env), [host] in self.projects().items():
            index = order[name]
            rate = (2 + 6 * (0.5 + 0.5 * math.sin(now / (37 + 11 * index) + index))) * (1 if env == PRODUCTION else 0.15)
            total = self._totals[host] = self._totals.get(host, 0.0) + rate * dt
            count = int(total)
            hosts[host] = HostCounters(
                requests=count, classes=[int(count * 0.9), int(count * 0.05), int(count * 0.04), int(count * 0.01)],
                bytes_out=count * (9000 + 3000 * index), buckets=[int(count * s) for s in _SPREAD[:len(BOUNDS)]])
        for host, rate, size in _EXTRA:
            self._totals[host] = self._totals.get(host, 0.0) + rate * dt
            count = int(self._totals[host])
            hosts[host] = HostCounters(requests=count, classes=[count, 0, 0, 0], bytes_out=count * size,
                                       buckets=[int(count * s) for s in _SPREAD[:len(BOUNDS)]])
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
        return {"bans": alerts[:4], "alerts": alerts, "passkeys": {"count": 1, "since": now - 86400},
                "firewall": _firewall(now)}


def _firewall(now: float) -> dict[str, Any]:
    as_of = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - now % 300))

    def counts(per_5m: int, size: int) -> dict[str, Any]:
        return {"packets_5m": per_5m, "bytes_5m": per_5m * size, "interval_s": 300,
                "per_min": round(per_5m / 5, 2), "packets_24h": per_5m * 288,
                "bytes_24h": per_5m * 288 * size, "covered_s": 86400}
    detail = {"as_of": as_of, "unavailable": [],
              "ports": {"logged": 2870, "unparsed": 0, "top": [{"proto": "UDP", "port": 443, "count": 1630},
                                                {"proto": "TCP", "port": 23, "count": 412},
                                                {"proto": "TCP", "port": 3389, "count": 298},
                                                {"proto": "ICMP", "port": None, "count": 140},
                                                {"proto": "TCP", "port": 8080, "count": 96}]},
              "bans": {"total": 15102, "top": [
                  {"scenario": "crowdsecurity/http-probing", "origin": "community", "count": 13272,
                   "label": "Probing for pages that don't exist"},
                  {"scenario": "crowdsecurity/ssh-bf", "origin": "community", "count": 1760,
                   "label": "SSH password guessing"},
                  {"scenario": "crowdsecurity/ssh-bf", "origin": "crowdsec", "count": 70,
                   "label": "SSH password guessing"}]}}
    return {"as_of": as_of, "ufw": counts(42, 60), "crowdsec": counts(17, 64), "unavailable": [],
            "detail": detail}
