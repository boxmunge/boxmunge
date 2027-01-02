# SPDX-License-Identifier: Apache-2.0
"""The health section: each tier's latest results, assembled into one
health.get answer in which every check carries its tier and age."""
from __future__ import annotations

import threading
from typing import Any, Callable

from boxmunge.access.requests import waiting_count
from boxmunge.commands.health_cmd import HealthCheck, HealthReport
from boxmunge.paths import BoxPaths


class HealthTiers:
    """The latest result of every check, by tier. A tier counts once it has
    run; the section is ready when both have."""

    def __init__(self, host: Any, paths: BoxPaths) -> None:
        self._host, self._paths = host, paths
        self._lock = threading.Lock()
        self._results: dict[str, dict[str, dict[str, Any]]] = {"fast": {}, "slow": {}}
        self.ran_at: dict[str, float | None] = {"fast": None, "slow": None}
        self._logged: set[str] = set()

    def _log_once(self, name: str) -> bool:
        """A failing check is logged on its first run per collector start,
        not every few seconds (root's tick does the same)."""
        with self._lock:
            first = name not in self._logged
            self._logged.add(name)
            return first

    def run(self, tier: str, *, now: float, wall: str) -> None:
        # apid's worker runs as root but sandboxed (few capabilities, no
        # netlink), where the root-only checks would misreport: they always
        # come from root's five-minute record instead (answer), whatever the uid.
        checks = self._host.health_pass(tier, log=self._log_once, skip_root=True)
        results = {c["name"]: {**c, "tier": tier, "checked_at": wall} for c in checks}
        with self._lock:
            self._results[tier] = results
            self.ran_at[tier] = now

    @property
    def ready(self) -> bool:
        return all(at is not None for at in self.ran_at.values())

    def answer(self) -> dict[str, Any]:
        """health.get's answer from the latest results (root's merged in)."""
        with self._lock:
            latest = {**self._results["fast"], **self._results["slow"]}
        merged = self._host.health_assemble(
            [{"name": c["name"], "status": c["status"], "detail": c["detail"]} for c in latest.values()],
            merge_root=True)
        checks = []
        for check in merged:
            own = latest.get(check["name"])
            if check["root_at"] is not None or own is None:
                tier, at = "root", _api_time(check["root_at"])
            else:
                tier, at = own["tier"], own["checked_at"]
            checks.append({"name": check["name"], "status": check["status"], "detail": check["detail"],
                           "tier": tier, "checked_at": at})
        report = HealthReport([HealthCheck(c["name"], c["status"], c["detail"]) for c in checks])
        return {"healthy": report.exit_code == 0, "exit_code": report.exit_code, "checks": checks,
                "access_requests_waiting": waiting_count(self._paths)}


def _api_time(value: str | None) -> str | None:
    if value is None:
        return None
    from datetime import datetime
    from boxmunge.api.timefmt import format_utc
    return format_utc(datetime.fromisoformat(value))


def stale_reason(ran_at: dict[str, float | None], limits: dict[str, float], now: float,
                 describe: Callable[[float], str]) -> str | None:
    for tier, at in ran_at.items():
        if at is not None and now - at > limits[tier]:
            return f"The {tier} health checks last ran {describe(now - at)} ago."
    return None
