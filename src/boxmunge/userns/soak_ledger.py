# SPDX-License-Identifier: Apache-2.0
"""Root's continuous health record for the reversible userns soak."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.userns.journal import JournalError, State, _checked_dir, load_journal, state

LEDGER = "userns-soak.json"


def timestamp(value: object) -> datetime:
    if not isinstance(value, str):
        raise ValueError("timestamp is missing")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return parsed


def read_private(paths, name: str) -> dict:
    if not _checked_dir(paths, create=False):
        raise FileNotFoundError(name)
    fd = open_regular_nofollow(paths.upgrade_root / name, os.O_RDONLY)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > 65536:
            raise ValueError(f"{name} must be an owner-only 0600 file, at most 64 KiB")
        doc = json.loads(stream.read(65537))
    if not isinstance(doc, dict) or type(doc.get("version")) is not int or doc["version"] != 1:
        raise ValueError(f"{name} has an invalid version or object")
    return doc


def write_private(paths, name: str, doc: dict) -> None:
    _checked_dir(paths, create=True)
    atomic_write_bytes(paths.upgrade_root / name, (json.dumps(doc) + "\n").encode(),
                       mode=0o600, owner=(os.geteuid(), os.getegid()), refuse_link=True)


def ledger_reason(paths, applied_at: str, now: datetime) -> str | None:
    """Why coverage is insufficient, or None. All uncertain records fail closed."""
    try:
        doc = read_private(paths, LEDGER)
        if set(doc) != {"version", "applied_at", "first_tick", "last_tick", "max_gap_s", "last_bad"}:
            raise ValueError("unexpected or missing fields")
        if doc["applied_at"] != applied_at:
            raise ValueError("record belongs to another migration")
        applied, first, last = map(timestamp, (applied_at, doc["first_tick"], doc["last_tick"]))
        gap = doc["max_gap_s"]
        if type(gap) not in (int, float) or not 0 <= gap <= 3600:
            raise ValueError("coverage gap exceeds one hour or is invalid")
        if not applied <= first <= last <= now:
            raise ValueError("record timestamps are inconsistent")
        if first - applied > timedelta(hours=1):
            raise ValueError("first tick was more than one hour after migration")
        if now - last > timedelta(minutes=15):
            raise ValueError("last tick is older than 15 minutes")
        bad = doc["last_bad"]
        if bad is not None:
            if (not isinstance(bad, dict) or set(bad) != {"at", "what"}
                    or not isinstance(bad["what"], list) or not bad["what"]
                    or not all(isinstance(w, str) and w for w in bad["what"])):
                raise ValueError("last_bad is malformed")
            when = timestamp(bad["at"])
            if not applied <= when <= last:
                raise ValueError("last_bad timestamp is inconsistent")
            if now - when <= timedelta(hours=24):
                return "unhealthy within the last 24 hours: " + "; ".join(bad["what"])
    except (OSError, JournalError, ValueError, TypeError, KeyError) as exc:
        return f"health record stale or missing: {exc}"
    return None


def record_tick(paths, what: list[str], *, now: datetime | None = None) -> None:
    """Append one tick, only while applied. Never replace an unreadable record."""
    now = now or datetime.now(timezone.utc)
    journal = load_journal(paths)
    if state(journal) not in (State.APPLIED, State.COMMITTING):
        return
    _checked_dir(paths, create=True)
    with exclusive_lock(paths.upgrade_root / "userns-soak.lock"):
        try:
            doc = read_private(paths, LEDGER)
        except FileNotFoundError:
            doc = None
        if doc is None or doc.get("applied_at") != journal.applied_at:
            doc = {"version": 1, "applied_at": journal.applied_at, "first_tick": now.isoformat(),
                   "last_tick": now.isoformat(), "max_gap_s": 0, "last_bad": None}
        else:
            gap = (now - timestamp(doc["last_tick"])).total_seconds()
            if gap < 0:
                raise ValueError("the userns soak clock moved backwards")
            doc["max_gap_s"] = max(doc["max_gap_s"], gap)
            doc["last_tick"] = now.isoformat()
        if what:
            doc["last_bad"] = {"at": now.isoformat(), "what": what}
        write_private(paths, LEDGER, doc)


def finish_tick(paths, result: int, failed: list[str]) -> None:
    """Record host errors as well as the project checks that check-all ran."""
    journal = load_journal(paths)
    if state(journal) not in (State.APPLIED, State.COMMITTING):
        return
    from boxmunge.userns.autocommit import fresh_health
    bad = fresh_health(paths)
    if result:
        bad.append("check-all: " + (", ".join(failed) if failed else f"status {result}"))
    record_tick(paths, bad)
