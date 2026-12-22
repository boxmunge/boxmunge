# SPDX-License-Identifier: Apache-2.0
"""schedule.get for a fixture box (apid dev mode): synthetic jobs around now."""
from __future__ import annotations

import time
from typing import Any


def _at(seconds: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(seconds))


def schedule(now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    day = 86400.0

    def job(unit: str, label: str, state: str, *, kind: str = "boxmunge", started: float | None = None,
            last: tuple[float, float, str, int] | None = None, next_in: float | None = None) -> dict[str, Any]:
        return {"unit": unit, "label": label, "kind": kind, "state": state,
                "started_at": None if started is None else _at(now - started),
                "last": None if last is None else {
                    "started_at": _at(now - last[0]), "ended_at": _at(now - last[1]),
                    "ok": last[2] == "success", "result": last[2], "exit_status": last[3]},
                "last_trigger_at": _at(now - (started or (last[0] if last else day))),
                "next_at": None if next_in is None else _at(now + next_in)}
    return {"as_of": _at(now - now % 300), "unavailable": None, "jobs": [
        job("boxmunge-maintenance.service", "Security scan and container updates", "running", started=420),
        job("dailyaidecheck.service", "File integrity check (AIDE)", "running", kind="os", started=95),
        job("boxmunge-docker-patch.service", "Docker updates", "scheduled", last=(700, 698, "success", 0), next_in=200),
        job("boxmunge-kev-watch.service", "Watch for newly exploited flaws", "scheduled",
            last=(1500, 1480, "success", 0), next_in=300),
        job("boxmunge-backup-sync.service", "Off-site backup copy", "scheduled",
            last=(day - 3600, day - 3900, "exit_code", 2), next_in=3600),
        job("boxmunge-backup.service", "Nightly backups", "scheduled", last=(day, day - 540, "success", 0),
            next_in=0.3 * day),
        job("apt-daily-upgrade.service", "OS updates", "scheduled", kind="os",
            last=(0.5 * day, 0.5 * day - 60, "success", 0), next_in=0.5 * day),
    ]}
