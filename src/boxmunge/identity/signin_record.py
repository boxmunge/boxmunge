# SPDX-License-Identifier: Apache-2.0
"""The sign-in alert's record and its counting (identity.signin_alert).

upgrade-root/identity-signin.json is root's and keeps, per outage key, `looks` (counted looks in a
row, stopping at LOOKS_STARTING so a steady outage writes nothing), `looked_at` (the last counted
look: two runs of the tick seconds apart count once), `since`, `alerted_at` (null until an alert
was delivered), `partial` (true when the last alert only said that sign-in may be down; else
absent), `worse_since` (the first look of the row that found sign-in down after such an alert)
and, once an alerted outage has ended, `ended_at` until its "works again" notice
is delivered. It is not scoped to a release, so an upgrade does not restart a count. Later keys
are kept; a damaged record is an error that names the file, never read as empty.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta

from boxmunge.health_checks.identity_findings import utc
from boxmunge.root_record import RecordError, read_json, write_json
from boxmunge.state import StateError

RECORD = "identity-signin.json"
WHAT = "sign-in alert record"
SERVICE = "service"
LOOKS = 2
LOOKS_STARTING = 4
LOOK_GAP = timedelta(minutes=4)    # the tick runs every five minutes
REPEAT = timedelta(hours=24)
_TIMES = ("since", "looked_at")


@dataclass(frozen=True)
class Outage:
    what: str
    fix: str
    starting: bool = False   # the slower kind: it counts to LOOKS_STARTING
    partial: bool = False    # sign-in goes on where the data is already up to date


def _damaged(paths, why: str) -> StateError:
    path = paths.upgrade_root / RECORD
    return StateError(f"{path} is damaged ({why}), so sign-in alerts cannot be judged. "
                      f"Remove it with: sudo rm {path}; the next check starts counting again")


def _is_time(value) -> bool:
    try:
        utc(value)
    except (ValueError, TypeError, AttributeError):
        return False
    return True


def _problem(entry) -> str | None:
    """Why a record entry is not one this release wrote; None when it is."""
    if not isinstance(entry, dict) or not {"looks", "alerted_at", *_TIMES} <= set(entry):
        return "each entry needs looks, since, looked_at and alerted_at"
    if type(entry["looks"]) is not int or entry["looks"] < 0:
        return "looks is not a count"
    if type(entry.get("partial", True)) is not bool:
        return "partial is not true or false"
    for key in (*_TIMES, "alerted_at", "ended_at", "worse_since"):
        if key in entry and not (_is_time(entry[key]) or (entry[key] is None and key == "alerted_at")):
            return f"{key} is not a time with a time zone"
    return None


def load(paths) -> dict:
    path = paths.upgrade_root / RECORD
    try:
        doc = read_json(paths, path, WHAT)
    except RecordError as e:
        raise StateError(f"{e}. If {RECORD} is damaged, remove it with: sudo rm {path}; "
                         f"the next check starts counting again") from e
    outages = doc.get("outages", {})
    if not isinstance(outages, dict):
        raise _damaged(paths, "outages is not a mapping")
    for key, entry in outages.items():
        if (why := _problem(entry)) is not None:
            raise _damaged(paths, f"{key}: {why}")
    return doc


def save(paths, doc: dict, outages: dict) -> dict:
    """Write the outages when they differ from the record's; the record as it is now."""
    if outages == doc.get("outages", {}):
        return doc
    doc = {**doc, "outages": copy.deepcopy(outages)}
    write_json(paths, paths.upgrade_root / RECORD, doc, WHAT)
    return doc


def told(entry: dict) -> bool:
    """An alert of this outage was delivered (not one of an outage that has ended and come back)."""
    return entry["alerted_at"] is not None and "ended_at" not in entry


def worse(entry: dict, outage: Outage) -> bool:
    """The last alert said that sign-in may be down, and now it is."""
    return entry.get("partial", False) and not outage.partial


def alerted(entry: dict, outage: Outage, now: datetime) -> None:
    """An alert of this outage was delivered."""
    entry["alerted_at"] = iso(now)
    entry.pop("ended_at", None)
    entry.pop("partial", None)
    entry.pop("worse_since", None)
    if outage.partial:
        entry["partial"] = True


def _over(entry: dict) -> bool:
    """The entry's latest outage has ended (`ended_at` of an earlier one is older than `since`)."""
    return "ended_at" in entry and utc(entry["since"]) <= utc(entry["ended_at"])


def iso(now: datetime) -> str:
    return now.isoformat().replace("+00:00", "Z")


def count(old: dict, outages: dict[str, Outage], live: dict, now: datetime) -> tuple[dict, list[str], list[str]]:
    """The new entries, the keys due an alert, and the keys that ended after an alert was delivered.
    Realms are not judged while the service is down: their entries stay as they are."""
    stamp = iso(now)
    new, due, ended = {}, [], []
    for key, outage in sorted(outages.items()):
        entry = {**old.get(key, {"alerted_at": None})}
        if "looks" not in entry or _over(entry):
            entry |= {"looks": 1, "since": stamp, "looked_at": stamp}   # a first look, or after it had ended
        elif entry["looks"] < LOOKS_STARTING and (utc(entry["looked_at"]) > now
                                                  or now - utc(entry["looked_at"]) >= LOOK_GAP):
            entry |= {"looks": entry["looks"] + 1, "looked_at": stamp}
        new[key] = entry
        needed = LOOKS_STARTING if outage.starting else LOOKS
        if told(entry) and worse(entry, outage):
            # Its looks start again: one of them may only have met a restart, which the alert advises.
            since = utc(entry.setdefault("worse_since", stamp))
            if since > now or now - since >= (needed - 1) * LOOK_GAP:
                due.append(key)
            continue
        entry.pop("worse_since", None)
        if entry["looks"] >= needed and (
                not told(entry) or utc(entry["alerted_at"]) > now   # stored by a wrong clock
                or now - utc(entry["alerted_at"]) >= REPEAT):
            due.append(key)
    for key, entry in old.items():
        if key in outages or (key != SERVICE and key.removeprefix("realm:") not in live):
            continue     # counted above, or a realm that is no longer live: dropped without a notice
        if key != SERVICE and SERVICE in outages:
            new[key] = entry
        elif entry["alerted_at"] is not None:
            new[key] = entry if _over(entry) else {**entry, "ended_at": stamp}   # kept until its notice is delivered
            ended.append(key)
    return new, due, ended
