# SPDX-License-Identifier: Apache-2.0
"""Tell a corrected known-exploited list from a partial or older one, and
remember why a list was last not refreshed.

A list that lacks CVEs the cached copy holds is either a correction by its
source or an answer that must not replace the cache: cut short, or an older
copy. The rule (``refusal``), for CISA's catalog and ENISA's list alike:

- a few missing CVEs (KEV_MAX_REMOVALS) are a correction;
- more are one only if the list is newer than the cached copy (the caller
  says so: it holds a fresh entry, or a later release date), and either
  - it is no smaller than the cached copy and drops at most
    KEV_REMOVAL_SHARE_PERCENT of it a day, or
  - the same CVEs were missing from its answers on KEV_STEADY_DAYS separate
    days, and it did not answer with them in between, nor did another source
    of the same list with a newer copy than the cached one (up to KEV_MAX_REMOVALS more recent ones
    may come with them, so a second correction does not start the wait over).

The share is a day's: it counts what was already accepted from the source,
the few included, so many refreshes in a row cannot empty the cache a little
at a time. Whatever is
accepted is recorded as withdrawn by the caller (cve.kev_withdrawals), so no
removal lifts a quarantine without the operator.

File: state/kev/refresh.json, {"sources": {URL: {"missing": {CVE: [day, ...]},
"failed": {"at", "why", "refused", "advice", "cause"} | null, "told":
{cause: day}}}}. A source has an entry only while its list is not being
refreshed; ``told`` holds the waits its owner was told about and the last day
each was met, and outlives a complete answer in between, so a source that
serves full and short lists in turn is not told about each time. Whoever
writes it holds kev_lock.lists_lock. It is a convenience: one that
cannot be read is started afresh (the wait begins again), and an earlier
boxmunge ignores it.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Collection, Set
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from typing import Any

from boxmunge.cve.kev_withdrawals import KEV_MAX_REMOVALS, KevWithdrawalsError, load_withdrawals
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

_LOGGER = logging.getLogger("boxmunge")

# The largest correction seen by the end of 2026 was 5 of 1,891 (0.3 %).
KEV_REMOVAL_SHARE_PERCENT = 1
# Five separate days span more than three full ones: longer than a source
# left broken over a weekend, and within the 8 days (kev.KEV_MAX_AGE_DAYS)
# after which the cached copy no longer counts.
KEV_STEADY_DAYS = 5
# Days older than this are another episode, not the same steady answer.
_STEADY_WINDOW = timedelta(days=2 * KEV_STEADY_DAYS)
_BUDGET_PERIOD = timedelta(days=1)
_MAX_LISTED = 10
_MAX_WHY = 1000


@dataclass(frozen=True)
class Failure:
    """Why a source's list was last not refreshed."""
    at: datetime
    why: str
    refused: bool   # it answered, but the answer was not taken
    advice: str     # what the operator can do, or for a wait, what ends it
    cause: str = ""  # Refusal.cause when the box is waiting; else ""


# Refusal.cause: what the box waits for before it takes a list.
OLDER = "older"          # a list newer than the cached copy; may never come
STEADY = "steady"        # the same CVEs missing on enough days
ALLOWANCE = "allowance"  # the day's allowance to be free again


@dataclass(frozen=True)
class Refusal:
    """Why a list that lacks cached CVEs is not taken yet."""
    why: str
    cause: str
    settles: str  # "the box ...": what ends the wait without the operator


def waiting_text(why: str, cause: str, settles: str, source: str, *, stale: bool) -> str:
    """A wait as the operator reads it. While the cached copy counts there is
    nothing to do; once it is stale, a source that may never move on has to
    be looked at."""
    if stale and cause == OLDER:
        return (f"{why}. {settles[0].upper()}{settles[1:]}. If this lasts, check what "
                f"{source} serves")
    return f"{why}. Nothing to do: {settles}"


def listed_ids(ids: Collection[str]) -> str:
    ordered = sorted(ids)
    more = len(ordered) - _MAX_LISTED
    return ", ".join(ordered[:_MAX_LISTED]) + (f" and {more} more" if more > 0 else "")


def _sources(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    path = paths.kev_refresh
    try:
        raw = read_text_nofollow_or_none(path)
        if raw is None:
            return {}
        sources = json.loads(raw)["sources"]
        for entry in sources.values():
            for days in entry["missing"].values():
                for day in days:
                    date.fromisoformat(day)
            if entry["failed"] is not None:
                _failure(entry["failed"])
            for day in entry["told"].values():
                date.fromisoformat(day)
        return sources
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        raise StateError(f"cannot read the KEV refresh record {path}: {e!r}; the next "
                         f"refresh starts it afresh") from e


def _failure(raw: dict[str, Any]) -> Failure:
    at = datetime.fromisoformat(raw["at"])
    if at.tzinfo is None:
        raise ValueError(f"time {raw['at']!r} has no timezone")
    if not (isinstance(raw["why"], str) and isinstance(raw["advice"], str)
            and isinstance(raw["refused"], bool) and isinstance(raw["cause"], str)):
        raise ValueError("a failure is not text")
    return Failure(at, raw["why"], raw["refused"], raw["advice"], raw["cause"])


def _warn(message: str) -> None:
    _LOGGER.warning(message, extra={"component": "cve-scan", "project": None, "detail": None})


def _sources_or_afresh(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    try:
        return _sources(paths)
    except StateError as e:
        _warn(str(e))
        return {}


def _write(paths: BoxPaths, sources: dict[str, dict[str, Any]]) -> None:
    try:
        atomic_write_text(paths.kev_refresh,
                          json.dumps({"sources": dict(sorted(sources.items()))}, indent=2) + "\n")
    except OSError as e:
        _warn(f"cannot write the KEV refresh record {paths.kev_refresh}: {e}; this refresh "
              f"does not count toward accepting a corrected list")


def last_failure(paths: BoxPaths, source: str) -> Failure | None:
    """Why ``source``'s list was last not refreshed; None when it was.
    Raises StateError."""
    raw = _sources(paths).get(source, {}).get("failed")
    return None if raw is None else _failure(raw)


def _plain(text: str) -> str:
    """``text`` as one printable line: it may quote what the source sent."""
    return "".join(c if c.isprintable() else "?" for c in text)[:_MAX_WHY]


def note_failure(paths: BoxPaths, source: str, failure: Failure) -> None:
    sources = _sources_or_afresh(paths)
    entry = sources.setdefault(source, {"missing": {}, "failed": None, "told": {}})
    entry["failed"] = {"at": failure.at.isoformat(), "why": _plain(failure.why),
                       "refused": failure.refused, "advice": failure.advice,
                       "cause": failure.cause}
    _write(paths, sources)


def note_refreshed(paths: BoxPaths, source: str, *, corrected: bool = False) -> None:
    """``source``'s list was cached: nothing is missing or failing.
    ``corrected``: it dropped CVEs, so what was waited for has come."""
    sources = _sources_or_afresh(paths)
    entry = sources.pop(source, None)
    if entry is None:
        return
    if entry["told"] and not corrected:
        kept = {"missing": {}, "failed": None, "told": entry["told"]}
        if kept == entry:
            return
        sources[source] = kept
    _write(paths, sources)


def told(paths: BoxPaths, source: str, today: date) -> Set[str]:
    """The causes the owner was told ``source``'s list waits for, unless the
    wait was last met too long ago to be the same one."""
    entry = _sources_or_afresh(paths).get(source, {"told": {}})
    return {cause for cause, day in entry["told"].items()
            if abs(today - date.fromisoformat(day)) <= _STEADY_WINDOW}


def note_told(paths: BoxPaths, source: str, cause: str, today: date) -> None:
    """The owner knows ``source``'s list waits for ``cause``; met today."""
    sources = _sources_or_afresh(paths)
    if source in sources:
        sources[source]["told"][cause] = today.isoformat()
        _write(paths, sources)


def note_listed(paths: BoxPaths, answered: Collection[str], listed: Set[str]) -> None:
    """An answer listed ``listed``: those CVEs are not steadily missing from
    ``answered`` (the source that gave it, and any other it speaks for)."""
    sources = _sources_or_afresh(paths)
    changed = False
    for source in set(answered) & sources.keys():
        entry = sources[source]
        kept = {cve: days for cve, days in entry["missing"].items() if cve not in listed}
        if kept != entry["missing"]:
            changed = True
            entry["missing"] = kept
    if changed:
        _write(paths, sources)


def _count_day(paths: BoxPaths, source: str, dropped: Set[str], today: date,
               ) -> dict[str, list[str]]:
    """Record that ``dropped``, all the cached CVEs the answer lacks, are
    missing today; {CVE: the days it was}."""
    sources = _sources_or_afresh(paths)
    entry = sources.setdefault(source, {"missing": {}, "failed": None, "told": {}})
    missing = {}
    for cve in sorted(dropped):
        before = {d for d in entry["missing"].get(cve, ())
                  if today - _STEADY_WINDOW <= date.fromisoformat(d) <= today}
        missing[cve] = sorted(before | {today.isoformat()})[-KEV_STEADY_DAYS:]
    if missing != entry["missing"]:
        entry["missing"] = missing
        _write(paths, sources)
    return missing


def _accepted_lately(paths: BoxPaths, family: Collection[str], cached: Set[str],
                     now: datetime) -> int:
    """How many withdrawals from ``family`` were accepted in the last day. One
    recorded for a CVE still in the cache was not: writing the cache failed."""
    try:
        return sum(w.source in family and cve not in cached
                   and now - datetime.fromisoformat(w.at) < _BUDGET_PERIOD
                   for cve, w in load_withdrawals(paths).items())
    except (ValueError, TypeError) as e:
        raise KevWithdrawalsError(
            f"cannot read a time in the KEV withdrawals {paths.kev_withdrawn}: {e}") from e


def refusal(paths: BoxPaths, source: str, cached: Set[str], listed: Set[str], *,
            newer: bool, now: datetime, family: Collection[str] = ()) -> Refusal | None:
    """Why ``listed``, answered by ``source``, may not replace ``cached`` yet,
    or None when it may (the module docstring has the rule). ``family`` is
    every source of the same list, ``source`` included: they share the day's
    allowance. Raises KevWithdrawalsError."""
    dropped = cached - listed
    if not dropped:
        return None
    share = max(KEV_MAX_REMOVALS, len(cached) * KEV_REMOVAL_SHARE_PERCENT // 100)
    left = max(0, share - _accepted_lately(paths, {source, *family}, cached, now))
    few = min(KEV_MAX_REMOVALS, left)
    if len(dropped) <= few:
        return None
    missing = f"{len(dropped)} cached CVEs are missing from it ({listed_ids(dropped)})"
    over = (f"{missing}, and with them the box would take more than {share} removals from "
            f"this list in one day")
    within = "the box asks again at every refresh and accepts the list by itself within a day"
    if len(dropped) <= KEV_MAX_REMOVALS:
        return Refusal(over, ALLOWANCE, within)
    no_smaller = len(listed) >= len(cached)
    if newer and no_smaller and len(dropped) <= left:
        return None
    today = now.date()
    days = _count_day(paths, source, dropped, today)
    if newer and sum(len(seen) < KEV_STEADY_DAYS for seen in days.values()) <= few:
        return None
    # The days still to come before the rule holds with a whole day's
    # allowance: the few most recent ones may come along.
    to_come = sorted((KEV_STEADY_DAYS - len(seen) for seen in days.values()),
                     reverse=True)[KEV_MAX_REMOVALS]
    fits = to_come == 0 or (no_smaller and len(dropped) <= share)
    if newer and fits:
        return Refusal(over, ALLOWANCE, within)
    waits = [] if newer else [
        "it is newer than the cached copy (this one may be an older copy)"]
    if not fits:
        waits.append(f"the same CVEs have been missing on {KEV_STEADY_DAYS} separate days "
                     f"(this is day {KEV_STEADY_DAYS - to_come}, so on "
                     f"{today + timedelta(days=to_come)} if it stays so)")
    return Refusal(f"{missing}, so it may be incomplete", STEADY if newer else OLDER,
                   f"the box asks again at every refresh and accepts the list by itself once "
                   f"{' and '.join(waits)}")
