# SPDX-License-Identifier: Apache-2.0
"""Refresh the cached ENISA EU KEV list (state/kev/enisa.json).

ENISA's EU Vulnerability Database publishes its known-exploited list as one
JSON dump: a list of objects with ``cveId``, ``sources`` (the catalogs that
list the CVE, ``cisa_kev`` and ``eukev_kev``) and ``dateAdded``. The cache
format is read by cve.exploited. The dump is asked for with the validators
the last one came with, so an unchanged list is a 304 that only renews the
cache's ``fetched_at``. The cache also keeps ``newest_added``, the latest
``dateAdded`` in the dump, to know an older copy by.

This source is additional to CISA's: whatever goes wrong here is logged and
returned as a failed SourceResult, never raised, so it cannot hold up the
CISA refresh. A dump that fails its checks leaves the previous cache alone.
"""
from __future__ import annotations

import http.client
import json
import logging
from datetime import date, datetime, timedelta
from typing import Any

from boxmunge.cve.exploited import ENISA_TAGS
from boxmunge.cve.kev_config import KevConfig
from boxmunge.cve.kev_corrections import Failure, listed_ids, note_failure, note_refreshed, refusal
from boxmunge.cve.kev_http import (
    NotModified, ResponseTooLarge, SourceResult, describe, download, unreachable_advice,
)
from boxmunge.cve.kev_withdrawals import KevWithdrawalsError, record_withdrawals
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import BoxPaths

_LOGGER = logging.getLogger("boxmunge")

ENISA_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"
# The dump held ~1,500 entries in November 2026 and only grows. Fewer is a
# broken feed, not a smaller list.
ENISA_MIN_ENTRIES = 1000


# What to do about a dump this box cannot use, whatever is wrong with it.
_WAIT = ("The box asks again at every refresh; if this lasts for days, look for a "
         "boxmunge update")


class _Rejected(Exception):
    """The dump came back but is not a usable list. ``advice`` is what the
    operator can do about it, "" when the message says it."""

    def __init__(self, reason: str, advice: str = _WAIT) -> None:
        super().__init__(reason)
        self.advice = advice


def _entries(body: bytes) -> tuple[dict[str, list[str]], dict[str, str]]:
    """({cve_id: sources}, {cve_id: dateAdded}) from a dump, or _Rejected. An
    entry no source lists any more is not listed."""
    try:
        dump = json.loads(body)
    except RecursionError:
        raise _Rejected("response JSON is nested too deeply") from None
    except ValueError as e:
        raise _Rejected(f"response is not JSON: {e}") from None
    if not isinstance(dump, list):
        raise _Rejected("response is not a JSON list")
    entries: dict[str, list[str]] = {}
    dates: dict[str, str] = {}
    for i, item in enumerate(dump):
        if not isinstance(item, dict):
            raise _Rejected(f"entry {i} is not an object")
        cve, sources, added = item.get("cveId"), item.get("sources"), item.get("dateAdded")
        if not isinstance(cve, str) or not cve:
            raise _Rejected(f"entry {i} has no 'cveId'")
        if not (isinstance(sources, list) and all(isinstance(s, str) for s in sources)):
            raise _Rejected(f"entry {i} ({cve}) has no 'sources' list of strings")
        if not isinstance(added, str):
            raise _Rejected(f"entry {i} ({cve}) has no 'dateAdded'")
        unknown = sorted(set(sources) - ENISA_TAGS.keys())
        if unknown:
            raise _Rejected(f"entry {i} ({cve}) has an unknown source tag "
                            f"{', '.join(map(repr, unknown))}: ENISA's list changed, so "
                            f"it was not cached")
        if not sources:
            continue
        dates[cve] = max(added, dates.get(cve, ""))
        merged = entries.setdefault(cve, [])
        merged.extend(s for s in sources if s not in merged)
    if len(entries) < ENISA_MIN_ENTRIES:
        raise _Rejected(f"it lists {len(entries)} CVEs, below the floor of "
                        f"{ENISA_MIN_ENTRIES} (the list only grows)")
    return entries, dates


def _cached(paths: BoxPaths) -> dict[str, Any] | None:
    """The cache document when it is usable, else None (a full fetch then
    replaces it). A cache is only confirmed unchanged if it can be rewritten."""
    raw = read_text_nofollow_or_none(paths.kev_enisa)
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
        ok = (isinstance(doc, dict) and isinstance(doc["entries"], dict)
              and isinstance(doc["fetched_at"], str)
              and all(isinstance(doc[k], (str, type(None))) for k in ("etag", "last_modified"))
              and _newest_cached(doc) is not None)
    except (ValueError, KeyError, TypeError):
        ok = False
    if not ok:
        _LOGGER.warning("ENISA cache %s is unreadable: fetching the list afresh", paths.kev_enisa,
                        extra={"component": "cve-scan", "project": None, "detail": None})
        return None
    return doc


def _newest_cached(cached: dict[str, Any]) -> date:
    """The latest ``dateAdded`` the cached copy held. A copy from before
    0.14.1 does not say: then the day it was fetched stands in for it."""
    newest = cached.get("newest_added")
    return (date.fromisoformat(newest) if newest is not None
            else datetime.fromisoformat(cached["fetched_at"]).date())


def _added(raw: str, now: datetime) -> date | None:
    """An entry's date; None when it is no date, or one still to come."""
    try:
        day = date.fromisoformat(raw[:10])
    except ValueError:
        return None
    return day if day <= now.date() + timedelta(days=1) else None


def _store(paths: BoxPaths, now: datetime, doc: dict[str, Any]) -> None:
    try:
        atomic_write_text(paths.kev_enisa, json.dumps(
            {"fetched_at": now.isoformat(), **doc}, indent=2) + "\n")
    except OSError as e:
        raise _Rejected(f"fetched, but the cache write failed: {e}", "") from e


def _fetch(paths: BoxPaths, now: datetime) -> str:
    """Refresh the cache; ``updated`` or ``unchanged``. Raises on failure."""
    cached = _cached(paths)
    got = download(ENISA_URL, **({"etag": cached["etag"], "last_modified": cached["last_modified"]}
                                 if cached else {}))
    if isinstance(got, NotModified):
        assert cached is not None  # validators were only sent with a cache
        _store(paths, now, {k: v for k, v in cached.items() if k != "fetched_at"})
        return "unchanged"
    entries, dates = _entries(got.body)
    added = {cve: day for cve, raw in dates.items() if (day := _added(raw, now)) is not None}
    newest = max(added.values(), default=None)
    _record_drops(paths, cached, entries, added, now)
    _store(paths, now, {"etag": got.etag, "last_modified": got.last_modified,
                        "newest_added": newest.isoformat() if newest else None,
                        "entries": entries})
    return "updated"


def _record_drops(paths: BoxPaths, cached: dict[str, Any] | None,
                  entries: dict[str, list[str]], added: dict[str, date], now: datetime) -> None:
    """Refuse a list that lacks cached CVEs because it is partial or older
    (cve.kev_corrections); record what a corrected one drops, before the
    cache is replaced, so a quarantine held for one stays until the operator
    accepts it (cve.kev_withdrawals), as for CISA's catalog."""
    held = {cve for cve, tags in cached["entries"].items() if tags} if cached else set()
    dropped = held - entries.keys()
    try:
        if cached and dropped:
            _check_drops(paths, cached, held, entries, added, now)
        record_withdrawals(paths, ENISA_URL, dropped, entries)
    except KevWithdrawalsError as e:
        raise _Rejected(f"fetched, but not cached: {e}. Repair or remove it as root", "") from e
    if dropped:
        _LOGGER.warning("ENISA's list no longer holds %s", listed_ids(dropped),
                        extra={"component": "cve-scan", "project": None,
                               "detail": {"source": ENISA_URL, "withdrawn": sorted(dropped)}})


def _check_drops(paths: BoxPaths, cached: dict[str, Any], held: set[str],
                 entries: dict[str, list[str]], added: dict[str, date], now: datetime) -> None:
    baseline = _newest_cached(cached)
    # Only a copy taken after the cached one can hold an entry the cache
    # lacks that was added since the cache's newest.
    newer = any(day >= baseline for cve, day in added.items() if cve not in held)
    refused = refusal(paths, ENISA_URL, held, entries.keys(), newer=newer, now=now)
    if refused is None and cached.get("newest_added") is not None and (
            max(added.values(), default=date.min) < baseline):
        refused = (f"it lacks {listed_ids(held - entries.keys())} and its newest entry is older "
                   f"than the cached copy's ({baseline}), so it is an older copy. Nothing to "
                   f"do: the box asks again at every refresh and accepts the list by itself "
                   f"once it holds an entry from {baseline} or later")
    if refused is not None:
        raise _Rejected(refused, "")


def refresh_enisa(paths: BoxPaths, config: KevConfig, now: datetime) -> SourceResult:
    """Refresh ENISA's list unless the operator turned it off."""
    if not config.enisa_enabled:
        return SourceResult(ENISA_URL, "disabled")
    try:
        status = _fetch(paths, now)
    except (_Rejected, ResponseTooLarge) as e:
        error = f"rejected: {e}"
        failure = Failure(now, str(e), True, e.advice if isinstance(e, _Rejected) else _WAIT)
    except (OSError, http.client.HTTPException) as e:
        error = describe(e)
        failure = Failure(now, error, False, unreachable_advice(ENISA_URL))
    else:
        note_refreshed(paths, ENISA_URL)
        return SourceResult(ENISA_URL, status)
    note_failure(paths, ENISA_URL, failure)
    _LOGGER.warning("ENISA KEV list not refreshed (%s)", error,
                    extra={"component": "cve-scan", "project": None,
                           "detail": {"source": ENISA_URL, "error": error}})
    return SourceResult(ENISA_URL, "failed", error)
