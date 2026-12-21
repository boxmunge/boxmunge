# SPDX-License-Identifier: Apache-2.0
"""Successive Caddy scrapes in, 15 min and 24 h windows out.

Each scrape after the first adds one step: per host, the counters' growth
since the previous scrape (requests, 2xx-5xx, bytes out, cumulative duration
buckets) and the seconds it covers. Steps go to a 15 min ring as they are and
into 1 min buckets for 24 h. A changed reload time means Caddy started its
counters again, so the step is the counters as they stand. A failed scrape
adds nothing: the next good one covers the gap. Windows report `covered_s`,
how much of them the history holds; with none covered every value is null.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from datetime import datetime, timezone
from typing import Any

from boxmunge.traffic_shield import Missing
from boxmunge.traffic_shield.caddy_metrics import BOUNDS, CLASSES, OTHER_HOST, HostCounters, Scrape

FINE_WINDOW = 900
DAY = 86400
MINUTE = 60
# A step: requests, 2xx, 3xx, 4xx, 5xx, bytes out, then one cumulative count per bound.
_WIDTH = 6 + len(BOUNDS)
REQUESTS, BYTES_OUT = 0, 5   # a step's request count and bytes out
Step = tuple[int, ...]


def _vector(c: HostCounters) -> Step:
    return (c.requests, *c.classes, c.bytes_out, *c.buckets)


def _add(into: dict[str, list[int]], steps: dict[str, Step]) -> None:
    for host, step in steps.items():
        total = into.setdefault(host, [0] * _WIDTH)
        for i, value in enumerate(step):
            total[i] += value


def quantile(q: float, count: int, buckets: Iterable[int]) -> float | None:
    """Seconds below which *q* of *count* requests finished, interpolated in
    the cumulative *buckets* (Prometheus's histogram_quantile); the largest
    bound when the rank lies beyond it; None with no requests."""
    if count <= 0:
        return None
    rank, below, lower = q * count, 0, 0.0
    for bound, cumulative in zip(BOUNDS, buckets):
        if cumulative >= rank:
            span = cumulative - below
            return lower + (bound - lower) * ((rank - below) / span if span else 1.0)
        below, lower = cumulative, bound
    return BOUNDS[-1]


def summary(total: list[int] | None, covered: float) -> dict[str, Any]:
    """The plugin-facing figures for one host group over *covered* seconds."""
    if covered <= 0:
        return {"requests": None, "rps": None, "status": dict.fromkeys(CLASSES), "bytes_out": None,
                "p50_ms": None, "p95_ms": None, "covered_s": 0}
    total = total or [0] * _WIDTH
    count, buckets = total[0], total[6:]
    ms = lambda q: None if (v := quantile(q, count, buckets)) is None else round(v * 1000, 1)  # noqa: E731
    return {"requests": count, "rps": round(count / covered, 3),
            "status": dict(zip(CLASSES, total[1:5])), "bytes_out": total[5],
            "p50_ms": ms(0.5), "p95_ms": ms(0.95), "covered_s": round(covered)}


def _iso(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class TrafficHistory:
    """Not thread-safe: the watcher holds its lock around every call."""

    def __init__(self) -> None:
        self._base: Scrape | None = None
        self._base_t = 0.0
        self.fine: deque[tuple[float, float, dict[str, Step]]] = deque(maxlen=FINE_WINDOW // 5)
        self.minutes: deque[tuple[int, float, dict[str, list[int]]]] = deque(maxlen=DAY // MINUTE + 1)
        self.unavailable: Missing | None = None
        self.since: float | None = None
        # The step the last add() recorded, (seconds, per-host step), or None
        # when it recorded none: the usage history's feed.
        self.last_step: tuple[float, dict[str, Step]] | None = None

    def add(self, scrape: Scrape | Missing, t: float, at: float, *,
            known: set[str] | None = None) -> set[str]:
        """One scrape taken at monotonic *t*, wall-clock (Unix) *at*. A host
        not in *known* (when given) is kept as OTHER_HOST, so the history
        holds one row per project host plus one, whatever Caddy labels.
        Returns the hosts folded so (with traffic in this step)."""
        self.last_step = None
        if isinstance(scrape, Missing):
            self.unavailable = scrape
            return set()
        self.unavailable = None
        base, self._base = self._base, scrape
        prev_t, self._base_t = self._base_t, t
        if base is None:
            self.since = at
            return set()
        restarted = scrape.reload != base.reload
        steps: dict[str, Step] = {}
        folded: set[str] = set()
        for host, counters in scrape.hosts.items():
            now = _vector(counters)
            before = None if restarted else base.hosts.get(host)
            then = _vector(before) if before is not None else (0,) * _WIDTH
            if any(a < b for a, b in zip(now, then)):
                then = (0,) * _WIDTH   # reset without a new reload time: count what is there
            step = tuple(a - b for a, b in zip(now, then))
            if any(step):
                key = host if known is None or host in known else OTHER_HOST
                if key != host and host != OTHER_HOST:
                    folded.add(host)
                merged = steps.get(key)
                steps[key] = step if merged is None else tuple(a + b for a, b in zip(merged, step))
        dt = t - prev_t
        self.last_step = (dt, steps)
        self.fine.append((at, dt, steps))
        minute = int(at // MINUTE)
        if not self.minutes or self.minutes[-1][0] != minute:
            self.minutes.append((minute, 0.0, {}))
        index, covered, totals = self.minutes[-1]
        _add(totals, steps)
        self.minutes[-1] = (index, covered + dt, totals)
        return folded

    def window(self, seconds: int, now: float) -> tuple[dict[str, list[int]], float]:
        """Per-host totals and covered seconds of the last *seconds*."""
        totals: dict[str, list[int]] = {}
        covered = 0.0
        if seconds <= FINE_WINDOW:
            for at, dt, steps in self.fine:
                if at > now - seconds:
                    _add(totals, steps)
                    covered += dt
        else:
            for minute, dt, minute_totals in self.minutes:
                if (minute + 1) * MINUTE > now - seconds:
                    _add(totals, {h: tuple(v) for h, v in minute_totals.items()})
                    covered += dt
        return totals, min(covered, float(seconds))

    def series(self, seconds: int, now: float, step: int) -> list[tuple[str, float, dict[str, list[int]]]]:
        """(start time, covered seconds, per-host totals) per *step* seconds of
        the last *seconds*, oldest first: the fine ring for 15 min, minutes beyond."""
        points: dict[int, tuple[float, dict[str, list[int]]]] = {}
        source: Iterable[tuple[float, float, dict[str, Any]]]
        if seconds <= FINE_WINDOW:
            source = ((at, dt, steps) for at, dt, steps in self.fine if at > now - seconds)
        else:
            source = ((m * MINUTE, dt, t) for m, dt, t in self.minutes if (m + 1) * MINUTE > now - seconds)
        for at, dt, steps in source:
            slot = int(at // step)
            covered, totals = points.get(slot, (0.0, {}))
            _add(totals, {h: tuple(v) for h, v in steps.items()})
            points[slot] = (covered + dt, totals)
        return [(_iso(slot * step), covered, totals) for slot, (covered, totals) in sorted(points.items())]
