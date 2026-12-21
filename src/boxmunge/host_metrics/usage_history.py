# SPDX-License-Identifier: Apache-2.0
"""Per-project share of CPU and web traffic over 24 h, 7 d and 30 d.

Every step the sampler or the traffic watcher records goes into two tiers at
once: 5 min buckets kept 24 h (the 24 h window) and 1 h buckets kept 30 d
(7 d and 30 d). Feeding both tiers, rather than rolling one into the other,
keeps every bucket exact with no rollup step; a window's edge is off by at
most one bucket (5 min of 24 h, 1 h of 7 d).

A bucket holds CPU as exact counter deltas, never percentages: microseconds
per project environment (production, or its staging copy), the box's busy
microseconds, and the seconds those steps cover;
traffic as requests and bytes out per project environment, boxmunge's own hosts'
(the dashboard and other plugin UIs, the sign-in host), the rest of the box's
traffic (hosts nothing lists: mostly scanners) and the seconds those steps
cover. Format 1 (no platform traffic, counted in other) still loads. Platform/other
CPU is box busy time minus the listed projects', worked out when read.

Thread-safe: the sampler and watcher threads record, request threads read.
Persistence is usage_store's; this module only shapes the document.
"""
from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from boxmunge.domain_index import ENVIRONMENTS

FINE_STEP, FINE_KEEP = 300, 86400
COARSE_STEP, COARSE_KEEP = 3600, 30 * 86400
WINDOWS = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
FORMAT = 2
_TIERS = (("fine", FINE_STEP, FINE_KEEP), ("coarse", COARSE_STEP, COARSE_KEEP))

# One bucket: [cpu covered s, box busy usec, traffic covered s, other requests,
# other bytes out, {(project, environment): [cpu usec, requests, bytes out]},
# platform requests, platform bytes out].
# The document writes the rows as [project, environment, cpu usec, requests,
# bytes out] (JSON keys are strings only).
Bucket = list[Any]
Unit = tuple[str, str]


def _empty() -> Bucket:
    return [0.0, 0, 0.0, 0, 0, {}, 0, 0]


def iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class UsageHistory:
    def __init__(self, *, wall: Callable[[], float] = time.time, since: float | None = None) -> None:
        self._wall = wall
        self._lock = threading.Lock()
        self._tiers: dict[str, dict[int, Bucket]] = {name: {} for name, _, _ in _TIERS}
        self.since = wall() if since is None else since
        self.cpus: int | None = None

    # --- recording -----------------------------------------------------------

    def record_cpu(self, dt: float, busy_usec: int, projects: dict[Unit, int], cpus: int) -> None:
        """One sampler step of *dt* seconds: the box's busy time and each
        (project, environment)'s, both in CPU microseconds."""
        with self._lock:
            self.cpus = cpus
            for bucket in self._buckets_locked():
                bucket[0] += dt
                bucket[1] += busy_usec
                for unit, usec in projects.items():
                    bucket[5].setdefault(unit, [0, 0, 0])[0] += usec

    def record_traffic(self, dt: float, projects: dict[Unit, tuple[int, int]],
                       platform: tuple[int, int], other: tuple[int, int]) -> None:
        """One watcher step of *dt* seconds: (requests, bytes out) per
        (project, environment), for boxmunge's own hosts and for the rest of the box."""
        with self._lock:
            for bucket in self._buckets_locked():
                bucket[2] += dt
                bucket[3] += other[0]
                bucket[4] += other[1]
                bucket[6] += platform[0]
                bucket[7] += platform[1]
                for unit, (requests, sent) in projects.items():
                    row = bucket[5].setdefault(unit, [0, 0, 0])
                    row[1] += requests
                    row[2] += sent

    def _buckets_locked(self) -> list[Bucket]:
        now = self._wall()
        found = []
        for name, step, keep in _TIERS:
            tier = self._tiers[name]
            start = int(now // step) * step
            bucket = tier.get(start)
            if bucket is None:
                for old in [s for s in tier if s + step <= now - keep]:
                    del tier[old]
                bucket = tier[start] = _empty()
            found.append(bucket)
        return found

    # --- reading ---------------------------------------------------------------

    def report(self, window: str) -> dict[str, Any]:
        """usage.get's shape for *window*: a row for every recorded (project,
        environment), by project then environment."""
        seconds = WINDOWS[window]
        name, step, _ = _TIERS[0] if seconds <= FINE_KEEP else _TIERS[1]
        now = self._wall()
        total = _empty()
        with self._lock:
            for start, bucket in self._tiers[name].items():
                if start + step > now - seconds:
                    _merge(total, bucket)
            since, cpus = self.since, self.cpus
        cpu_s, busy, web_s, other_req, other_bytes, rows, platform_req, platform_bytes = total
        listed = sum(row[0] for row in rows.values())
        cpu_covered, web_covered = min(round(cpu_s), seconds), min(round(web_s), seconds)
        return {
            "window": window, "since": iso(since), "covered_s": max(cpu_covered, web_covered),
            "cpu": {"projects": [{"project": p, "env": e, "cpu_seconds": _seconds(r[0])}
                                 for (p, e), r in sorted(rows.items())],
                    # Box and cgroup counters are read microseconds apart, so
                    # the projects' sum can pass box busy time by that jitter.
                    "other_seconds": _seconds(max(busy - listed, 0)),
                    "total_busy_seconds": _seconds(busy), "cpus": cpus, "covered_s": cpu_covered},
            "traffic": {"projects": [{"project": p, "env": e, "requests": r[1], "bytes_out": r[2]}
                                     for (p, e), r in sorted(rows.items())],
                        "platform_requests": platform_req, "platform_bytes_out": platform_bytes,
                        "other_requests": other_req, "other_bytes_out": other_bytes,
                        "covered_s": web_covered},
        }

    # --- the persisted document ------------------------------------------------

    def document(self) -> dict[str, Any]:
        with self._lock:
            return {"format": FORMAT, "since": self.since, "cpus": self.cpus,
                    **{name: [[start, *b[:5], [[p, e, *r] for (p, e), r in sorted(b[5].items())], b[6], b[7]]
                              for start, b in sorted(tier.items())]
                       for name, tier in self._tiers.items()}}

    @classmethod
    def from_document(cls, doc: Any, *, wall: Callable[[], float] = time.time) -> UsageHistory:
        """Raises ValueError for anything but a document this module wrote."""
        if not isinstance(doc, dict) or set(doc) != {"format", "since", "cpus", *(n for n, _, _ in _TIERS)}:
            raise ValueError("not a usage history document")
        if type(doc["format"]) is not int or doc["format"] not in (1, FORMAT):
            raise ValueError(f"usage history format {doc['format']!r}, expected {FORMAT}")
        if not _number(doc["since"]):
            raise ValueError("since is not a time")
        cpus = doc["cpus"]
        if cpus is not None and not (_count(cpus) and cpus > 0):
            raise ValueError("cpus is not a CPU count")
        history = cls(wall=wall, since=float(doc["since"]))
        history.cpus = cpus
        for name, step, _ in _TIERS:
            history._tiers[name] = _buckets(doc[name], step, doc["format"])
        return history


def _buckets(entries: Any, step: int, version: int) -> dict[int, Bucket]:
    """Format 1 buckets have no platform totals: its traffic was counted in other."""
    if not isinstance(entries, list):
        raise ValueError("a tier is not a list")
    tier: dict[int, Bucket] = {}
    width = 7 if version == 1 else 9
    for entry in entries:
        if not isinstance(entry, list) or len(entry) != width:
            raise ValueError("a bucket is not [start, five totals, projects, two platform totals]")
        start, cpu_s, busy, web_s, other_req, other_bytes, rows, platform_req, platform_bytes = (
            [*entry, 0, 0] if version == 1 else entry)
        if not _count(start) or start % step or start in tier:
            raise ValueError(f"bucket start {start!r} is not a fresh multiple of {step}")
        if not (_number(cpu_s) and _number(web_s)
                and all(map(_count, (busy, other_req, other_bytes, platform_req, platform_bytes)))):
            raise ValueError("a bucket total is not a non-negative number")
        tier[start] = [float(cpu_s), busy, float(web_s), other_req, other_bytes, _rows(rows), platform_req, platform_bytes]
    return tier


def _rows(entries: Any) -> dict[Unit, list[int]]:
    if not isinstance(entries, list):
        raise ValueError("a bucket's projects are not a list")
    rows: dict[Unit, list[int]] = {}
    for row in entries:
        if not (isinstance(row, list) and len(row) == 5 and isinstance(row[0], str) and row[0]
                and row[1] in ENVIRONMENTS and all(map(_count, row[2:]))):
            raise ValueError("a bucket row is not [project, environment, cpu usec, requests, bytes out]")
        if (row[0], row[1]) in rows:
            raise ValueError(f"a bucket lists {row[0]} {row[1]} twice")
        rows[(row[0], row[1])] = row[2:]
    return rows


def _merge(into: Bucket, bucket: Bucket) -> None:
    for i in (0, 1, 2, 3, 4, 6, 7):
        into[i] += bucket[i]
    for unit, row in bucket[5].items():
        total = into[5].setdefault(unit, [0, 0, 0])
        for i in range(3):
            total[i] += row[i]


def _seconds(usec: int) -> float:
    return round(usec / 1e6, 3)


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _number(value: Any) -> bool:
    return (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and value >= 0)
