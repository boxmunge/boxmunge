# SPDX-License-Identifier: Apache-2.0
"""Root's record of firewall drops, and the shield's view of it.

Root's tick (check-all) calls `tick` every five minutes: it reads nft's
counters (firewall_drops.nft) and UFW's default deny, the filter tables'
INPUT and FORWARD policy counters (firewall_drops.policy), folds them into
the record and writes it, root:root 0600, at state/firewall-drops.json
(paths.firewall_drops). The API worker's shield watcher calls `view`; the
worker runs as root, so root is the only reader and deploy, which can write
state/, cannot even read it.

The record keeps each counted rule's last counters (`rules`) and up to 24 h
of points, each with the packets and bytes dropped per source since the
previous reading and over how many seconds. nftables counters only grow
until their rule is replaced: a reboot, `ufw reload` and a bouncer restart
all reload the rules with fresh counters. A policy counter, keyed
`<family>/filter/<chain>/policy`, is one more rule. So a rule's drops since
the last reading are its counter minus the last one, or its whole counter
when the rule is new (its key, which carries nft's handle, is not in the
record) or its counter went down: a reset is counted from zero, never as a
negative.
The record also holds the kernel's boot id: when it differs from the last
reading's, the machine rebooted and every rule is new, so the baselines are
discarded and the first reading after a boot counts nothing (a counter that
had already passed its old value by then would otherwise be undercounted).

Trust is root_health's: the reader takes only a regular, singly linked file
owned by root that group and other cannot write (deploy can write state/, so
it can remove the record, never make one), and refuses one dated in the
future. A record removed shows as not recorded yet.
"""
from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.firewall_drops import (
    FUTURE, NO_BOUNCER_TABLES, NO_UFW, NOT_RECORDED, SOURCES, STALE, UNTRUSTED, nft, policy,
)
from boxmunge.paths import BoxPaths
from boxmunge.root_health import FUTURE_SLACK, STALE_AFTER, RecordUnusable, read_trusted
from boxmunge.traffic_shield import NO_PREVIOUS, TOO_LARGE, UNEXPECTED, UNREADABLE

VERSION = 1
WINDOW = timedelta(hours=24)
MAX_POINTS = 600      # 24 h of five-minute ticks is 288; manual check-all runs add a few
MAX_RULES = 4096      # per source; UFW's chains hold tens
READ_LIMIT = 1 << 20
BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
_SOURCE_REASONS = frozenset({NO_UFW, NO_BOUNCER_TABLES, UNREADABLE, TOO_LARGE, UNEXPECTED})


class RecordProblem(Exception):
    """The tick wrote its record, but something in it is worth a log entry."""


class Unparseable(RecordUnusable):
    """Root's record, but not one this version reads."""


class FutureDated(RecordUnusable):
    """Root's record, dated in the future (a clock stepped back?)."""


# --- root's tick -------------------------------------------------------------

def read_boot_id() -> str:
    with open(BOOT_ID_PATH, encoding="ascii") as f:
        return f.read().strip()


def tick(paths: BoxPaths, *, now: datetime | None = None,
         read: Callable[[], dict[str, nft.Counters]] = nft.read,
         read_policy: Callable[[], dict[str, tuple[int, int]]] | None = None,
         boot_id: str | None = None) -> None:
    """Read nft's counters and UFW's default deny (policy), fold them into
    the record and write it. Raises RecordProblem, after writing, when nft
    or the policy counters could not be read or the old record could not be
    used (a fresh one is started)."""
    now = now or datetime.now(timezone.utc)
    boot_id = read_boot_id() if boot_id is None else boot_id
    problems = []
    try:
        previous = load(paths, now)
    except RecordUnusable as e:
        previous = None
        problems.append(f"the previous record could not be used, so it starts anew: {e}")
    readings: dict[str, nft.Counters] | nft.NftError
    try:
        found = read()
    except nft.NftError as e:
        readings = e
        problems.append(f"nft could not be read ({e.reason}): {e}")
    else:
        readings, policy_problem = with_policy(found, read_policy or policy.read)
        problems += [policy_problem] if policy_problem else []
    write(paths, fold(previous, readings, now, boot_id))
    if problems:
        raise RecordProblem("; ".join(problems))


def with_policy(readings: dict[str, nft.Counters],
                read_policy: Callable[[], dict[str, tuple[int, int]]]) -> tuple[dict[str, nft.Counters], str | None]:
    """`readings` with UFW's default deny added to its rules, and the problem
    when the policy counters could not be read: then UFW's source is
    unavailable for that reason (its rules alone would undercount)."""
    ufw = readings["ufw"]
    if ufw.missing is not None:
        return readings, None
    try:
        counted = read_policy()
    except nft.NftError as e:
        return ({**readings, "ufw": nft.Counters({}, e.reason)},
                f"the policy counters could not be read ({e.reason}): {e}")
    return {**readings, "ufw": nft.Counters({**ufw.rules, **counted})}, None


def fold(previous: dict[str, Any] | None, readings: dict[str, nft.Counters] | nft.NftError,
         now: datetime, boot_id: str) -> dict[str, Any]:
    """The next record: `previous` (a checked record, or None) with this
    tick's readings. A failed read keeps the last counters, so the next good
    one counts across the gap, unless the machine rebooted since (another
    boot id): then every baseline is discarded."""
    if previous and previous["boot_id"] != boot_id:
        previous = {**previous, "rules": {}}
    rules = dict(previous["rules"]) if previous else {}
    points = list(previous["points"]) if previous else []
    if isinstance(readings, nft.NftError):
        status = {s: readings.reason for s in SOURCES}
    else:
        status, point = {}, {"at": now.isoformat()}
        for source in SOURCES:
            found = readings[source]
            if found.missing is None and len(found.rules) > MAX_RULES:
                found = nft.Counters({}, TOO_LARGE)
            status[source] = found.missing
            last = rules.get(source)
            if last is not None and now - datetime.fromisoformat(last["at"]) >= WINDOW:
                last = None   # a day or more ago: its drops would not all be in the window
            if found.missing is not None:
                rules.pop(source, None)
                point[source] = None
                continue
            point[source] = None if last is None else _delta(last, found.rules, now)
            rules[source] = {"at": now.isoformat(),
                             "counters": {k: list(v) for k, v in sorted(found.rules.items())}}
        points.append(point)
    cutoff = now - WINDOW
    points = [p for p in points if datetime.fromisoformat(p["at"]) > cutoff][-MAX_POINTS:]
    return {"version": VERSION, "written_at": now.isoformat(), "boot_id": boot_id,
            "status": status, "rules": rules, "points": points}


def _delta(last: dict[str, Any], current: dict[str, tuple[int, int]], now: datetime) -> list[int]:
    """[packets, bytes, seconds] dropped since `last` (one source's rules)."""
    before = last["counters"]
    packets = octets = 0
    for key, (p, b) in current.items():
        old = before.get(key)
        if old is not None and p >= old[0] and b >= old[1]:
            p, b = p - old[0], b - old[1]
        packets, octets = packets + p, octets + b
    seconds = max(round((now - datetime.fromisoformat(last["at"])).total_seconds()), 0)
    return [packets, octets, seconds]


def write(paths: BoxPaths, doc: dict[str, Any]) -> None:
    atomic_write_bytes(paths.firewall_drops, (json.dumps(doc, separators=(",", ":")) + "\n").encode(),
                       mode=0o600, owner=(os.geteuid(), os.getegid()))


# --- reading ---------------------------------------------------------------

def load(paths: BoxPaths, now: datetime) -> dict[str, Any] | None:
    """The record, checked; None when there is none. Raises RecordUnusable
    for one root did not write alone, Unparseable for one that does not
    parse and FutureDated for one dated in the future."""
    path = paths.firewall_drops
    data = read_trusted(path, READ_LIMIT)
    if data is None:
        return None
    try:
        doc = _checked(json.loads(data))
    except (ValueError, KeyError, TypeError) as e:
        raise Unparseable(f"{path} does not parse ({type(e).__name__}: {e})") from e
    written = datetime.fromisoformat(doc["written_at"])
    if written - now > FUTURE_SLACK:
        raise FutureDated(f"{path} is dated {written.isoformat()}, in the future")
    return doc


def _stamp(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError("a time is not text")
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError("a time has no time zone")
    return moment


def _count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _checked(doc: Any) -> dict[str, Any]:
    """`doc` when it is a record of this version; ValueError otherwise."""
    if not isinstance(doc, dict) or set(doc) != {"version", "written_at", "boot_id", "status", "rules", "points"}:
        raise ValueError("not a firewall drop record")
    if doc["version"] != VERSION:
        raise ValueError(f"version {doc['version']!r}, not {VERSION}")
    written = _stamp(doc["written_at"])
    if not isinstance(doc["boot_id"], str) or not doc["boot_id"]:
        raise ValueError("boot_id is not text")
    status, rules, points = doc["status"], doc["rules"], doc["points"]
    if not isinstance(status, dict) or set(status) != set(SOURCES) or not all(
            v is None or v in _SOURCE_REASONS for v in status.values()):
        raise ValueError("status is not a known reason or null per source")
    if not isinstance(rules, dict) or not set(rules) <= set(SOURCES):
        raise ValueError("rules is not an object of sources")
    for kept in rules.values():
        counters = kept.get("counters") if isinstance(kept, dict) else None
        if not isinstance(counters, dict) or len(counters) > MAX_RULES:
            raise ValueError("a source's rules are not {at, counters}")
        _stamp(kept["at"])
        if not all(isinstance(v, list) and len(v) == 2 and all(map(_count, v)) for v in counters.values()):
            raise ValueError("a rule's counters are not [packets, bytes]")
    if not isinstance(points, list) or len(points) > MAX_POINTS:
        raise ValueError("points is not a list of at most MAX_POINTS")
    last = None
    for point in points:
        if not isinstance(point, dict) or not set(point) <= {"at", *SOURCES}:
            raise ValueError("a point is not {at, sources}")
        at = _stamp(point["at"])
        if at > written or (last is not None and at < last):
            raise ValueError("points are not in time order up to written_at")
        last = at
        for source in SOURCES:
            value = point.get(source)
            if value is not None and not (isinstance(value, list) and len(value) == 3
                                          and all(map(_count, value))):
                raise ValueError("a point's counts are not [packets, bytes, seconds]")
    return doc


# --- the shield's view (the API worker) --------------------------------------

def empty_counts() -> dict[str, Any]:
    return {"packets_5m": None, "bytes_5m": None, "interval_s": None, "per_min": None,
            "packets_24h": None, "bytes_24h": None, "covered_s": 0}


def view(paths: BoxPaths, now: datetime, warn: Callable[[str, str], None]) -> dict[str, Any]:
    """shield.get's `firewall`: counts per source, never a rule or address.
    A record that cannot be used gives every source its stable reason, and
    its detail goes to `warn` (the operational log, once a day)."""
    out: dict[str, Any] = {"as_of": None, **{s: empty_counts() for s in SOURCES}, "unavailable": []}
    try:
        doc = load(paths, now)
    except RecordUnusable as e:
        warn("firewall drop record", str(e))
        doc = None
        why = (FUTURE if isinstance(e, FutureDated) else UNEXPECTED if isinstance(e, Unparseable)
               else UNTRUSTED)
    else:
        why = NOT_RECORDED if doc is None else None
    if doc is not None:
        written = datetime.fromisoformat(doc["written_at"])
        out["as_of"] = written.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        if now - written > STALE_AFTER:
            why = STALE
    if why is not None:
        out["unavailable"] = [{"source": s, "reason": why} for s in SOURCES]
        return out
    for source in SOURCES:
        reason = doc["status"][source]
        if reason is None:
            reason = _fill(out[source], doc, source, now)
        if reason is not None:
            out["unavailable"].append({"source": source, "reason": reason})
    return out


def _fill(fields: dict[str, Any], doc: dict[str, Any], source: str, now: datetime) -> str | None:
    """Fill one source's counts from a fresh record; the reason when the
    latest point holds none for it yet."""
    latest = doc["points"][-1] if doc["points"] else None
    if latest is None or latest["at"] != doc["written_at"] or latest.get(source) is None:
        return NO_PREVIOUS
    packets, octets, seconds = latest[source]
    fields.update(packets_5m=packets, bytes_5m=octets, interval_s=seconds,
                  per_min=round(packets * 60 / seconds, 2) if seconds else None)
    cutoff = now - WINDOW
    day = [p[source] for p in doc["points"]
           if p.get(source) is not None and datetime.fromisoformat(p["at"]) > cutoff]
    fields.update(packets_24h=sum(d[0] for d in day), bytes_24h=sum(d[1] for d in day),
                  covered_s=min(sum(d[2] for d in day), int(WINDOW.total_seconds())))
    return None
