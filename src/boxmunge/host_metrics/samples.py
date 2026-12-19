# SPDX-License-Identifier: Apache-2.0
"""Two readings in, one sample out: rates over the interval between them.

A reading is {"t": monotonic seconds, "cpu", "memory", "network", "disk_io",
"disk_space": tuple or Missing, "projects": {environment: {project:
{container id: counters}}} or Missing}. Each project row is its production
part, with its staging part nested under "staging": null while no staging
container runs, else the same fields. A rate needs the counter in both readings and never
goes negative: a counter that went backwards (a device removed, a container
restarted) is null for that sample with the reason, not a zero. A project
with no running containers is null throughout, with reason NOT_RUNNING.
Reasons are the stable constants of host_metrics; details never reach here.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics import (
    BACKWARDS as _BACKWARDS, CPU_COUNT, NO_CPU_TIME, NO_PREVIOUS as _NO_PREVIOUS, NOT_RUNNING,
    STARTED as _STARTED, Missing,
)

BOX_METRICS = ("cpu", "memory", "network", "disk_io", "disk_space")
_RATES = ("net_rx_bytes_per_s", "net_tx_bytes_per_s", "disk_read_bytes_per_s", "disk_write_bytes_per_s")


def _rates(before: Any, after: Any, dt: float, unavailable: list[str]) -> tuple[int | None, ...]:
    if isinstance(after, Missing):
        unavailable.append(after.reason)
        return (None, None)
    if isinstance(before, Missing):
        unavailable.append(_NO_PREVIOUS)
        return (None, None)
    if any(a < b for a, b in zip(after, before)):
        unavailable.append(_BACKWARDS)
        return (None, None)
    return tuple(round((a - b) / dt) for a, b in zip(after, before))


def _cpu_pct(before: Any, after: Any, unavailable: list[str]) -> float | None:
    if isinstance(after, Missing):
        unavailable.append(after.reason)
        return None
    if isinstance(before, Missing):
        unavailable.append(_NO_PREVIOUS)
        return None
    busy, total = after[0] - before[0], after[1] - before[1]
    if busy < 0 or total < 0:
        unavailable.append(_BACKWARDS)
        return None
    if total == 0:
        unavailable.append(NO_CPU_TIME)
        return None
    return round(100 * busy / total, 1)


def _box(prev: dict[str, Any], cur: dict[str, Any], dt: float) -> tuple[dict[str, Any], list[dict[str, str]]]:
    reasons: dict[str, list[str]] = {name: [] for name in BOX_METRICS}
    cpu = _cpu_pct(prev["cpu"], cur["cpu"], reasons["cpu"])
    rx, tx = _rates(prev["network"], cur["network"], dt, reasons["network"])
    read, written = _rates(prev["disk_io"], cur["disk_io"], dt, reasons["disk_io"])
    memory, space = cur["memory"], cur["disk_space"]
    for name, value in (("memory", memory), ("disk_space", space)):
        if isinstance(value, Missing):
            reasons[name].append(value.reason)
    mem_total, mem_used = (None, None) if isinstance(memory, Missing) else (memory[0], memory[0] - memory[1])
    used, total = (None, None) if isinstance(space, Missing) else space
    box = {"cpu_pct": cpu, "mem_used_bytes": mem_used, "mem_total_bytes": mem_total,
           "net_rx_bytes_per_s": rx, "net_tx_bytes_per_s": tx,
           "disk_read_bytes_per_s": read, "disk_write_bytes_per_s": written,
           "disk_used_bytes": used, "disk_total_bytes": total}
    return box, [{"metric": name, "reason": text[0]} for name, text in reasons.items() if text]


def _nth(value: Any, index: int) -> Any:
    return value if value is None or isinstance(value, Missing) else value[index]


def _part(before: dict[str, Any] | None, after: dict[str, Any], dt: float,
          cpus: int | None) -> dict[str, Any]:
    """One environment's figures. *before* is None when the previous reading
    could not map projects."""
    if not after:
        return {"containers": 0, "cpu_pct": None, "mem_bytes": None,
                **dict.fromkeys(_RATES), "unavailable": NOT_RUNNING}
    reasons: list[str] = []
    started = before is None or any(cid not in before for cid in after)
    if started:
        reasons.append(_NO_PREVIOUS if before is None else _STARTED)

    def total(values: list[Any]) -> int | None:
        missing = [v.reason for v in values if isinstance(v, Missing)]
        reasons.extend(missing)
        return None if missing else sum(v for v in values if v is not None)

    def rate(pick: Callable[[dict[str, Any]], Any]) -> int | None:
        if started:
            return None
        deltas = []
        for cid, counters in after.items():
            now, then = pick(counters), pick(before[cid])  # type: ignore[index]
            if now is None:
                continue  # not counted here (shared network namespace)
            if isinstance(now, Missing) or isinstance(then, Missing):
                reasons.append(now.reason if isinstance(now, Missing) else _NO_PREVIOUS)
                return None
            if now < then:
                reasons.append(_BACKWARDS)
                return None
            deltas.append(now - then)
        return round(sum(deltas) / dt)

    cpu_usec = rate(lambda c: c["cpu_usec"])
    if cpu_usec is not None and cpus is None:
        reasons.append(CPU_COUNT)
    cpu = None if cpu_usec is None or cpus is None else round(cpu_usec / (cpus * 10_000), 1)
    return {
        "containers": len(after), "cpu_pct": cpu,
        "mem_bytes": total([c["mem_bytes"] for c in after.values()]),
        "net_rx_bytes_per_s": rate(lambda c: _nth(c["net"], 0)),
        "net_tx_bytes_per_s": rate(lambda c: _nth(c["net"], 1)),
        "disk_read_bytes_per_s": rate(lambda c: _nth(c["io"], 0)),
        "disk_write_bytes_per_s": rate(lambda c: _nth(c["io"], 1)),
        "unavailable": "; ".join(dict.fromkeys(reasons)) or None,
    }


def _project(name: str, earlier: dict[str, Any] | None, now: dict[str, Any], dt: float,
             cpus: int | None) -> dict[str, Any]:
    """*name*'s row: production, and staging nested (None while not running)."""
    def before(env: str) -> dict[str, Any] | None:
        return None if earlier is None else earlier[env].get(name, {})
    staging = now[STAGING].get(name)
    return {"project": name, **_part(before(PRODUCTION), now[PRODUCTION][name], dt, cpus),
            "staging": _part(before(STAGING), staging, dt, cpus) if staging else None}


def build_sample(prev: dict[str, Any], cur: dict[str, Any], seq: int, at: str) -> dict[str, Any]:
    """The sample for the interval from *prev* to *cur*. CPU percentages are
    of the whole box (every CPU), for the box and for each project alike."""
    dt = cur["t"] - prev["t"]
    if dt <= 0:
        raise ValueError("readings must be taken in order")
    box, unavailable = _box(prev, cur, dt)
    projects = []
    if isinstance(cur["projects"], Missing):
        unavailable.append({"metric": "projects", "reason": cur["projects"].reason})
    else:
        cpus = None if isinstance(cur["cpu"], Missing) else cur["cpu"][2]
        earlier = None if isinstance(prev["projects"], Missing) else prev["projects"]
        now = cur["projects"]
        projects = [_project(name, earlier, now, dt, cpus) for name in sorted(now[PRODUCTION])]
    return {"seq": seq, "at": at, "box": box, "projects": projects, "unavailable": unavailable}
