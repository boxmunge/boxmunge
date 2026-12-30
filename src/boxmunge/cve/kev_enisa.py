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
from boxmunge.cve.kev_corrections import (
    OLDER, Failure, Refusal, listed_ids, note_failure, note_listed, note_refreshed, refusal,
)
from boxmunge.cve.kev_http import (
    CACHE_ADVICE, RETRY_ADVICE, Downloaded, NotModified, ResponseTooLarge, SourceResult,
    describe, download, unreachable_advice,
)
from boxmunge.cve.kev_lock import KevLockError, lists_lock
from boxmunge.cve.kev_withdrawals import KevWithdrawalsError, record_withdrawals
from boxmunge.fileutil import atomic_write_text
from boxmunge.fs_nofollow import read_text_nofollow_or_none
from boxmunge.paths import BoxPaths

_LOGGER = logging.getLogger("boxmunge")

ENISA_URL = "https://euvdservices.enisa.europa.eu/api/kev/dump"
# The dump held ~1,500 entries in November 2026. Fewer is a broken feed,
# not a corrected list.
ENISA_MIN_ENTRIES = 1000


# What to do about a dump this box cannot use, whatever is wrong with it.
_WAIT = ("The box asks again at every refresh; if this lasts for days, look for a "
         "boxmunge update")


class _Rejected(Exception):
    """The dump came back but is not a usable list. ``advice`` is what the
    operator can do about it; ``cause`` is set when the box is waiting."""

    def __init__(self, reason: str, advice: str = _WAIT, cause: str = "") -> None:
        super().__init__(reason)
        self.advice = advice
        self.cause = cause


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
                        f"{ENISA_MIN_ENTRIES} (the whole list is longer)")
    return entries, dates


def _cached(paths: BoxPaths) -> dict[str, Any] | None:
    """The cache document when it is usable, else None (a full fetch then
    replaces it). A cache is only confirmed unchanged if it can be rewritten."""
    try:
        raw = read_text_nofollow_or_none(paths.kev_enisa)
    except OSError as e:
        raise _Rejected(f"the cached copy {paths.kev_enisa} cannot be read: {e}",
                        "Put it back as a plain file, as root") from e
    if raw is None:
        return None
    try:
        doc = json.loads(raw)
        ok = (isinstance(doc, dict) and isinstance(doc["entries"], dict)
              and isinstance(doc["fetched_at"], str)
              and all(isinstance(doc[k], (str, type(None))) for k in ("etag", "last_modified"))
              and _newest_dated(doc) is not None)
    except (ValueError, KeyError, TypeError, RecursionError):
        ok = False
    if not ok:
        _LOGGER.warning("ENISA cache %s is unreadable: fetching the list afresh", paths.kev_enisa,
                        extra={"component": "cve-scan", "project": None, "detail": None})
        return None
    return doc


def _newest_dated(cached: dict[str, Any]) -> date:
    """The latest ``dateAdded`` the cached copy held. A copy from before
    0.14.1 does not say: then the day it was fetched stands in for it."""
    newest = cached.get("newest_added")
    return (date.fromisoformat(newest) if newest is not None
            else datetime.fromisoformat(cached["fetched_at"]).date())


def _newest_cached(cached: dict[str, Any], now: datetime) -> date | None:
    """That date to hold a new list to, or None for one more than a day ahead: the
    clock was ahead when it was stored, and it would hold back every list
    until then (as for CISA's, kev_refresh._baseline)."""
    newest = _newest_dated(cached)
    return newest if newest <= now.date() + timedelta(days=1) else None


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
        raise _Rejected(f"fetched, but the cache write failed: {e}", CACHE_ADVICE) from e


def _take(paths: BoxPaths, now: datetime, asked: dict[str, Any] | None,
          got: Downloaded | NotModified) -> str:
    """Judge the answer against the cache as it is now, and cache it;
    ``updated`` or ``unchanged``, or _Rejected. The caller holds lists_lock."""
    cached = _cached(paths)
    if isinstance(got, NotModified):
        # Unless another refresh has replaced the copy that was asked about.
        if cached is not None and asked is not None and cached["entries"] == asked["entries"]:
            _store(paths, now, {k: v for k, v in cached.items() if k != "fetched_at"})
        return "unchanged"
    entries, dates = _entries(got.body)
    note_listed(paths, (ENISA_URL,), entries.keys())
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
        raise _Rejected(f"fetched, but not cached: {e}", e.advice) from e
    if dropped:
        _LOGGER.warning("ENISA's list no longer holds %s", listed_ids(dropped),
                        extra={"component": "cve-scan", "project": None,
                               "detail": {"source": ENISA_URL, "withdrawn": sorted(dropped)}})


def _check_drops(paths: BoxPaths, cached: dict[str, Any], held: set[str],
                 entries: dict[str, list[str]], added: dict[str, date], now: datetime) -> None:
    baseline = _newest_cached(cached, now)
    # Only a copy taken after the cached one can hold an entry the cache
    # lacks that was added since the cache's newest.
    newer = baseline is None or any(
        day >= baseline for cve, day in added.items() if cve not in held)
    refused = refusal(paths, ENISA_URL, held, entries.keys(), newer=newer, now=now)
    if refused is None and baseline is not None and cached.get("newest_added") is not None and (
            max(added.values(), default=date.min) < baseline):
        refused = Refusal(
            f"it lacks {listed_ids(held - entries.keys())} and its newest entry is older than "
            f"the cached copy's ({baseline}), so it is an older copy", OLDER,
            f"the box asks again at every refresh and accepts the list by itself once it "
            f"holds an entry from {baseline} or later")
    if refused is not None:
        raise _Rejected(refused.why, refused.settles, refused.cause)


def _refresh(paths: BoxPaths, now: datetime) -> tuple[str, Failure | None]:
    """(status, why it failed). Raises KevLockError."""
    failure = got = asked = None
    try:
        asked = _cached(paths)
        got = download(ENISA_URL, **({"etag": asked["etag"],
                                      "last_modified": asked["last_modified"]} if asked else {}))
    except _Rejected as e:
        failure = Failure(now, str(e), True, e.advice)
    except ResponseTooLarge as e:
        failure = Failure(now, str(e), True, _WAIT)
    except (OSError, http.client.HTTPException) as e:
        failure = Failure(now, describe(e), False, unreachable_advice(ENISA_URL))
    with lists_lock(paths):
        if got is not None:
            try:
                status = _take(paths, now, asked, got)
                note_refreshed(paths, ENISA_URL)
                return status, None
            except _Rejected as e:
                failure = Failure(now, str(e), True, e.advice, e.cause)
        assert failure is not None
        note_failure(paths, ENISA_URL, failure)
    return "failed", failure


def refresh_enisa(paths: BoxPaths, config: KevConfig, now: datetime) -> SourceResult:
    """Refresh ENISA's list unless the operator turned it off."""
    if not config.enisa_enabled:
        return SourceResult(ENISA_URL, "disabled")
    try:
        status, failure = _refresh(paths, now)
        if failure is None:
            return SourceResult(ENISA_URL, status)
        error = f"rejected: {failure.why}" if failure.refused else failure.why
        if failure.cause:
            error += f". Meanwhile {failure.advice}"
    except KevLockError as e:
        error = f"not cached: {e}"
        # Without the lock: health says so, at worst losing a day's count.
        note_failure(paths, ENISA_URL, Failure(now, error, True, RETRY_ADVICE))
    _LOGGER.warning("ENISA KEV list not refreshed (%s)", error,
                    extra={"component": "cve-scan", "project": None,
                           "detail": {"source": ENISA_URL, "error": error}})
    return SourceResult(ENISA_URL, "failed", error)
