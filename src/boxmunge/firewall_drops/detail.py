# SPDX-License-Identifier: Apache-2.0
"""Root's record of what the firewall drops, and the shield's view of it.

Root's tick calls `tick` every five minutes; it reads the sources
(detail_sources: blocked ports from UFW's log, CrowdSec's bans by kind) at
most every REFRESH and writes state/firewall-detail.json
(paths.firewall_detail), root:root 0600, through root_records. A source
that cannot be read is written with its reason, never with the last
answer. Counts only: no address leaves root.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge import root_records
from boxmunge.firewall_drops import detail_sources
from boxmunge.paths import BoxPaths
from boxmunge.root_health import RecordUnusable
from boxmunge.traffic_shield import NO_CROWDSEC, TOO_LARGE, UNEXPECTED, UNREADABLE
from boxmunge.traffic_shield.crowdsec import label

VERSION = 1
REFRESH = timedelta(minutes=15)
STALE_AFTER = timedelta(minutes=45)
SOURCES = ("ports", "bans")
WHAT = "firewall detail"
_REASONS = frozenset({UNREADABLE, TOO_LARGE, UNEXPECTED, NO_CROWDSEC})
_ORIGINS = frozenset(detail_sources.ORIGINS.values()) | {"other"}

Reader = Callable[[], dict[str, Any]]


class RecordProblem(Exception):
    """The tick wrote its record, but a source could not be read: worth a log entry."""


def build(readers: dict[str, Reader], now: datetime) -> tuple[dict[str, Any], list[str]]:
    """The record from each source's reader, and the problems to log."""
    doc: dict[str, Any] = {"version": VERSION, "written_at": now.isoformat()}
    problems = []
    for source in SOURCES:
        try:
            doc[source], doc[f"{source}_unavailable"] = readers[source](), None
        except root_records.SourceError as e:
            doc[source], doc[f"{source}_unavailable"] = None, e.reason
            if e.reason != NO_CROWDSEC:
                problems.append(f"{source} ({e.reason}): {e}")
    return doc, problems


def tick(paths: BoxPaths, *, now: datetime | None = None,
         readers: dict[str, Reader] | None = None) -> None:
    """Refresh the record when it is REFRESH old or cannot be used. Raises
    RecordProblem, after writing, when a source could not be read."""
    now = now or datetime.now(timezone.utc)
    try:
        previous = root_records.load(paths.firewall_detail, now, checked)
    except RecordUnusable:
        previous = None
    if previous is not None and now - root_records.stamp(previous["written_at"]) < REFRESH:
        return
    doc, problems = build(readers or {"ports": detail_sources.read_ports,
                                      "bans": detail_sources.read_bans}, now)
    root_records.write(paths.firewall_detail, doc)
    if problems:
        raise RecordProblem("the firewall detail could not all be read: " + "; ".join(problems))


def _text(value: Any, longest: int) -> bool:
    return isinstance(value, str) and 0 < len(value) <= longest


def checked(doc: Any) -> dict[str, Any]:
    """`doc` when it is a record of this version; ValueError otherwise."""
    if set(doc) != {"version", "written_at", *SOURCES, *(f"{s}_unavailable" for s in SOURCES)} \
            or doc["version"] != VERSION:
        raise ValueError("not a firewall detail record of this version")
    for source in SOURCES:
        reason = doc[f"{source}_unavailable"]
        if (reason is None) == (doc[source] is None) or (reason is not None and reason not in _REASONS):
            raise ValueError(f"{source} is neither counts nor a known reason")
    ports, bans = doc["ports"], doc["bans"]
    if ports is not None:
        if set(ports) != {"top", "logged", "unparsed"} or not root_records.count(ports["logged"]) \
                or not root_records.count(ports["unparsed"]) \
                or not isinstance(ports["top"], list) or len(ports["top"]) > detail_sources.TOP_PORTS:
            raise ValueError("ports is not {top, logged, unparsed}")
        for row in ports["top"]:
            if set(row) != {"proto", "port", "count"} or not _text(row["proto"], 12) \
                    or not (row["port"] is None or (root_records.count(row["port"]) and row["port"] <= 65535)) \
                    or not root_records.count(row["count"]):
                raise ValueError("a port row is not {proto, port, count}")
    if bans is not None:
        if set(bans) != {"top", "total"} or not root_records.count(bans["total"]) \
                or not isinstance(bans["top"], list) or len(bans["top"]) > detail_sources.TOP_BANS:
            raise ValueError("bans is not {top, total}")
        for row in bans["top"]:
            if set(row) != {"scenario", "origin", "count"} or not _text(row["scenario"], 120) \
                    or row["origin"] not in _ORIGINS or not root_records.count(row["count"]):
                raise ValueError("a ban row is not {scenario, origin, count}")
    return doc


def empty() -> dict[str, Any]:
    return {"as_of": None, "ports": None, "bans": None, "unavailable": []}


def view(paths: BoxPaths, now: datetime, warn: Callable[[str, str], None]) -> dict[str, Any]:
    """shield.get's `firewall.detail`: the top blocked ports and the bans
    by kind in plain words; a source that cannot be shown has its reason."""
    doc, reason = root_records.usable(paths.firewall_detail, now, checked, WHAT, warn,
                                      stale_after=STALE_AFTER)
    out = empty()
    if doc is not None:
        written = root_records.stamp(doc["written_at"]).astimezone(timezone.utc)
        out["as_of"] = written.isoformat(timespec="seconds").replace("+00:00", "Z")
    if reason is not None:
        out["unavailable"] = [{"source": s, "reason": reason} for s in SOURCES]
        return out
    assert doc is not None
    out["ports"] = doc["ports"]
    if doc["bans"] is not None:
        out["bans"] = {"total": doc["bans"]["total"],
                       "top": [{**row, "label": label(row["scenario"])} for row in doc["bans"]["top"]]}
    out["unavailable"] = [{"source": s, "reason": doc[f"{s}_unavailable"]} for s in SOURCES
                          if doc[f"{s}_unavailable"] is not None]
    return out
