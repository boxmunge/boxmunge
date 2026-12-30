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
    days, none of which listed them (up to KEV_MAX_REMOVALS more recent ones
    may come with them, so a second correction does not start the wait over).

The share is a day's: it counts what was already accepted from the source,
the few included, so many refreshes in a row cannot empty the cache a little
at a time. Whatever is
accepted is recorded as withdrawn by the caller (cve.kev_withdrawals), so no
removal lifts a quarantine without the operator.

File: state/kev/refresh.json, {"sources": {URL: {"missing": {CVE: [day, ...]},
"failed": {"at", "why", "refused", "advice"} | null}}}. A source has an entry
only while its list is not being refreshed. It is a convenience: one that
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
    advice: str     # what the operator can do; "" when ``why`` says it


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
        return sources
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise StateError(f"cannot read the KEV refresh record {path}: {e!r}; the next "
                         f"refresh starts it afresh") from e


def _failure(raw: dict[str, Any]) -> Failure:
    at = datetime.fromisoformat(raw["at"])
    if at.tzinfo is None:
        raise ValueError(f"time {raw['at']!r} has no timezone")
    if not (isinstance(raw["why"], str) and isinstance(raw["advice"], str)
            and isinstance(raw["refused"], bool)):
        raise ValueError("a failure is not text")
    return Failure(at, raw["why"], raw["refused"], raw["advice"])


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
    entry = sources.setdefault(source, {"missing": {}, "failed": None})
    entry["failed"] = {"at": failure.at.isoformat(), "why": _plain(failure.why),
                       "refused": failure.refused, "advice": failure.advice}
    _write(paths, sources)


def note_refreshed(paths: BoxPaths, source: str) -> None:
    """``source``'s list was cached: nothing is missing or failing."""
    sources = _sources_or_afresh(paths)
    if sources.pop(source, None) is not None:
        _write(paths, sources)


def _count_day(paths: BoxPaths, source: str, dropped: Set[str], today: date,
               ) -> dict[str, list[str]]:
    """Record that ``dropped`` are missing today; {CVE: the days it was}. A
    CVE the source listed again since is forgotten."""
    sources = _sources_or_afresh(paths)
    entry = sources.setdefault(source, {"missing": {}, "failed": None})
    missing = {}
    for cve in sorted(dropped):
        before = {d for d in entry["missing"].get(cve, ())
                  if today - _STEADY_WINDOW <= date.fromisoformat(d) <= today}
        missing[cve] = sorted(before | {today.isoformat()})[-KEV_STEADY_DAYS:]
    if missing != entry["missing"]:
        entry["missing"] = missing
        _write(paths, sources)
    return missing


def _accepted_lately(paths: BoxPaths, family: Collection[str], now: datetime) -> int:
    """How many withdrawals from ``family`` were accepted in the last day."""
    try:
        return sum(w.source in family and now - datetime.fromisoformat(w.at) < _BUDGET_PERIOD
                   for w in load_withdrawals(paths).values())
    except (ValueError, TypeError) as e:
        raise KevWithdrawalsError(
            f"cannot read a time in the KEV withdrawals {paths.kev_withdrawn}: {e}") from e


def refusal(paths: BoxPaths, source: str, cached: Set[str], listed: Set[str], *,
            newer: bool, now: datetime, family: Collection[str] = ()) -> str | None:
    """Why ``listed``, answered by ``source``, may not replace ``cached``, or
    None when it may (the module docstring has the rule). ``family`` is every
    source of the same list, ``source`` included: they share the day's
    budget. Raises KevWithdrawalsError."""
    dropped = cached - listed
    if not dropped:
        return None
    share = max(KEV_MAX_REMOVALS, len(cached) * KEV_REMOVAL_SHARE_PERCENT // 100)
    left = max(0, share - _accepted_lately(paths, {source, *family}, now))
    few = min(KEV_MAX_REMOVALS, left)
    if len(dropped) <= few:
        return None
    missing = f"{len(dropped)} cached CVEs are missing from it ({listed_ids(dropped)})"
    if len(dropped) <= KEV_MAX_REMOVALS:
        return (f"{missing}, and with them the box would take more than {share} removals from "
                f"this list in one day. Nothing to do: it accepts them by itself within a day")
    small = len(listed) >= len(cached) and len(dropped) <= left
    if newer and small:
        return None
    today = now.date()
    days = _count_day(paths, source, dropped, today)
    recent = [seen for seen in days.values() if len(seen) < KEV_STEADY_DAYS]
    steady = len(recent) <= few
    if newer and steady:
        return None
    waits = []
    if not newer:
        waits.append("it is newer than the cached copy (this one may be an older copy)")
    if not (small or steady):
        seen = min(map(len, recent))
        waits.append(f"the same CVEs have been missing on {KEV_STEADY_DAYS} separate days "
                     f"(this is day {seen}, so on "
                     f"{today + timedelta(days=KEV_STEADY_DAYS - seen)} if it stays so)")
    return (f"{missing}, so it may be incomplete. Nothing to do: the box asks again at "
            f"every refresh and accepts the list by itself once {' and '.join(waits)}")
