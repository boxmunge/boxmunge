# SPDX-License-Identifier: Apache-2.0
"""The plugin-facing shapes of traffic.get, shield.get and the shield view.

Pure functions of the watcher's state: the history, the host -> project map
and the last shield readings. Reasons only, never a Missing's detail.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.traffic_shield import PENDING, Missing
from boxmunge.traffic_shield import crowdsec
from boxmunge.traffic_shield.traffic import TrafficHistory, summary

WINDOWS = (("15m", 900, 10), ("24h", 86400, 3600))   # name, seconds, series step
SHIELD_SOURCES = ("bans", "alerts", "passkeys")


def iso(at: float | None) -> str | None:
    if at is None:
        return None
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _group(totals: dict[str, list[int]], hosts: list[str] | None) -> list[int] | None:
    rows = [totals[h] for h in (totals if hosts is None else hosts) if h in totals]
    return [sum(column) for column in zip(*rows)] if rows else None


def _point(total: list[int] | None) -> dict[str, int]:
    total = total or [0] * 6
    return {"requests": total[0], "5xx": total[4], "bytes_out": total[5]}


def traffic(history: TrafficHistory, projects: dict[str, list[str]] | Missing, now: float,
            step_s: int) -> dict[str, Any]:
    """*projects* maps each project to its hosts, or is why it cannot."""
    mapped = {} if isinstance(projects, Missing) else projects
    windows = []
    for name, seconds, step in WINDOWS:
        totals, covered = history.window(seconds, now)
        series = []
        for at, point_covered, point_totals in history.series(seconds, now, step):
            series.append({"at": at, "covered_s": round(point_covered),
                           "box": _point(_group(point_totals, None)),
                           "projects": [{"project": p, **_point(_group(point_totals, hosts))}
                                        for p, hosts in sorted(mapped.items())]})
        windows.append({
            "window": name, "seconds": seconds, "box": summary(_group(totals, None), covered),
            "projects": [{"project": p, **summary(_group(totals, hosts), covered)}
                         for p, hosts in sorted(mapped.items())],
            "series": series,
        })
    unavailable = []
    if history.unavailable is not None:
        unavailable.append({"source": "caddy", "reason": history.unavailable.reason})
    elif history.since is None:
        unavailable.append({"source": "caddy", "reason": PENDING})
    if isinstance(projects, Missing):
        unavailable.append({"source": "projects", "reason": projects.reason})
    return {"step_s": step_s, "since": iso(history.since), "windows": windows, "unavailable": unavailable}


Readings = dict[str, Any]   # "bans", "alerts", "passkeys": a reading or a Missing; "at": Unix time;
#                             "firewall": firewall_drops.record.view's section


def _unavailable(readings: Readings | None) -> list[dict[str, str]]:
    if readings is None:
        return [{"source": s, "reason": PENDING} for s in SHIELD_SOURCES]
    return [{"source": s, "reason": readings[s].reason} for s in SHIELD_SOURCES
            if isinstance(readings[s], Missing)]


def shield(readings: Readings | None) -> dict[str, Any]:
    pending = Missing(PENDING)
    bans = pending if readings is None else readings["bans"]
    alerts = pending if readings is None else readings["alerts"]
    keys = pending if readings is None else readings["passkeys"]
    counts = crowdsec.aggregates(bans, alerts)
    return {
        "checked_at": None if readings is None else iso(readings["at"]),
        "bans": {"active": counts["active"], "new_24h": counts["new_24h"], "alerts_24h": counts["alerts_24h"],
                 "capped": counts["capped"]},
        "scenarios_24h": counts["scenarios_24h"],
        "passkey_failures": {"count_24h": None if isinstance(keys, Missing) else keys["count"],
                             "since": None if isinstance(keys, Missing) else iso(keys["since"])},
        "firewall": _firewall(readings),
        "unavailable": _unavailable(readings),
    }


def _firewall(readings: Readings | None) -> dict[str, Any]:
    """Root's record as firewall_drops.record.view read it; before the first
    read, every source pending."""
    if readings is not None:
        return readings["firewall"]
    from boxmunge.firewall_drops import SOURCES
    from boxmunge.firewall_drops.record import empty_counts
    return {"as_of": None, **{s: empty_counts() for s in SOURCES},
            "unavailable": [{"source": s, "reason": PENDING} for s in SOURCES]}


def shield_detail(readings: Readings | None) -> dict[str, Any]:
    pending = Missing(PENDING)
    found = crowdsec.detail(pending if readings is None else readings["bans"],
                            pending if readings is None else readings["alerts"])
    return {"checked_at": None if readings is None else iso(readings["at"]), **found,
            "unavailable": [u for u in _unavailable(readings) if u["source"] != "passkeys"]}
