# SPDX-License-Identifier: Apache-2.0
"""Root's continuous health record for the reversible userns soak."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.lock_file import root_lock
from boxmunge.userns.journal import JournalError, State, _checked_dir, load_journal, state

LEDGER = "userns-soak.json"
# Continuous clean coverage an automatic commit needs, as long as the soak.
COVERAGE = timedelta(hours=48)
# A longer silence (power off, a stopped timer, a clock jump) restarts it.
MAX_GAP = timedelta(hours=1)
# A backwards clock step this small is an adjustment, not lost coverage.
CLOCK_SLACK = timedelta(minutes=5)
MANUAL_COMMIT = "sudo /opt/boxmunge/bin/boxmunge-upgrade userns-commit"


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


def _last_reset(doc: dict) -> dict | None:
    reset = doc.get("last_reset")  # optional in records written before reset reporting
    if reset is not None:
        if (not isinstance(reset, dict) or set(reset) != {"at", "what"}
                or not isinstance(reset["what"], list) or not reset["what"]
                or not all(isinstance(w, str) and w for w in reset["what"])
                or timestamp(reset["at"]) != timestamp(doc["first_tick"])):
            raise ValueError("last_reset is malformed or inconsistent")
    return reset


def ledger_reason(paths, applied_at: str, now: datetime, *, require_coverage: bool = True) -> str | None:
    """Why coverage is insufficient, or None. All uncertain records fail closed."""
    try:
        doc = read_private(paths, LEDGER)
        if set(doc) - {"last_reset"} != {"version", "applied_at", "first_tick", "last_tick", "max_gap_s", "last_bad"}:
            raise ValueError("unexpected or missing fields")
        if doc["applied_at"] != applied_at:
            raise ValueError("record belongs to another migration")
        timestamp(applied_at)
        first, last = timestamp(doc["first_tick"]), timestamp(doc["last_tick"])
        gap = doc["max_gap_s"]
        if type(gap) not in (int, float) or not 0 <= gap <= MAX_GAP.total_seconds():
            raise ValueError("coverage gap exceeds one hour or is invalid")
        # Not anchored to applied_at: a clock set back restarts coverage
        # (record_tick), possibly before the migration's own timestamp.
        if not first <= last <= now + CLOCK_SLACK:
            raise ValueError("record timestamps are inconsistent")
        if now - last > timedelta(minutes=15):
            raise ValueError("last tick is older than 15 minutes")
        _last_reset(doc)
        bad = doc["last_bad"]
        if bad is not None:
            if (not isinstance(bad, dict) or set(bad) != {"at", "what"}
                    or not isinstance(bad["what"], list) or not bad["what"]
                    or not all(isinstance(w, str) and w for w in bad["what"])):
                raise ValueError("last_bad is malformed")
            when = timestamp(bad["at"])
            if not when <= last:
                raise ValueError("last_bad timestamp is inconsistent")
            if now - when <= timedelta(hours=24):
                return "unhealthy within the last 24 hours: " + "; ".join(bad["what"])
        if require_coverage and now - first < COVERAGE:
            return (f"the health record covers only since {first.isoformat()} (it began late or "
                    f"restarted after a fault, coverage gap or clock change); automatic commit waits for 48 hours "
                    f"of continuous coverage, until {(first + COVERAGE).isoformat()}. To commit "
                    f"sooner, check health and run: {MANUAL_COMMIT}")
    except (OSError, JournalError, ValueError, TypeError, KeyError) as exc:
        return f"health record stale or missing: {exc}. To commit by hand, check health and run: {MANUAL_COMMIT}"
    return None


def coverage_start(paths, applied_at: str) -> datetime | None:
    """When the current health coverage began, or None when the ledger is
    missing, unreadable here (it is root's) or for another migration."""
    try:
        doc = read_private(paths, LEDGER)
        if doc.get("applied_at") != applied_at:
            return None
        return timestamp(doc["first_tick"])
    except (OSError, JournalError, ValueError, TypeError, KeyError):
        return None


def commit_due(paths, applied_at: str, applied: datetime) -> datetime:
    """When the automatic commit is due: the soak after the migration, or after
    the current coverage began if that restarted later."""
    from boxmunge.userns.commit import SOAK
    started = coverage_start(paths, applied_at)
    return applied + SOAK if started is None else max(applied + SOAK, started + SOAK)


def reset_detail(paths, applied_at: str) -> str:
    """The latest reset remains visible through recovery, without a health fault loop."""
    try:
        doc = read_private(paths, LEDGER)
    except FileNotFoundError:
        return ""
    if doc.get("applied_at") != applied_at:
        return ""
    reset = _last_reset(doc)
    if reset is None:
        return ""
    return f"userns soak clock reset at {timestamp(reset['at']).isoformat()} because " + "; ".join(reset["what"])


def record_tick(paths, what: list[str], *, now: datetime | None = None) -> None:
    """Append one tick, only while applied. Never replace an unreadable record."""
    given = now
    journal = load_journal(paths)
    if state(journal) not in (State.APPLIED, State.COMMITTING):
        return
    _checked_dir(paths, create=True)
    with root_lock(paths, paths.upgrade_root / "userns-soak.lock"):
        # Read the clock under the lock: two check-alls at once must not
        # record an earlier tick after a later one.
        now = given or datetime.now(timezone.utc)
        try:
            doc = read_private(paths, LEDGER)
        except FileNotFoundError:
            doc = None
        if doc is None or doc.get("applied_at") != journal.applied_at:
            doc = {"version": 1, "applied_at": journal.applied_at, "first_tick": now.isoformat(),
                   "last_tick": now.isoformat(), "max_gap_s": 0, "last_bad": None}
        else:
            gap = now - timestamp(doc["last_tick"])
            if timedelta(0) > gap >= -CLOCK_SLACK:
                # A step back of a few minutes (a clock adjustment) is not a
                # gap in coverage: keep the later tick.
                now, gap = timestamp(doc["last_tick"]), timedelta(0)
            if gap < timedelta(0) or gap > MAX_GAP:
                # Unobserved time, or a clock that moved backwards: coverage
                # restarts now rather than blocking for ever.
                doc["first_tick"], doc["max_gap_s"] = now.isoformat(), 0
                why = ("clock moved backwards" if gap < timedelta(0)
                       else f"health coverage gap of {gap.total_seconds():.0f} seconds")
                doc["last_reset"] = {"at": now.isoformat(), "what": [why]}
                bad = doc.get("last_bad")
                if isinstance(bad, dict) and timestamp(bad.get("at")) > now:
                    bad["at"] = now.isoformat()
            else:
                doc["max_gap_s"] = max(doc["max_gap_s"], gap.total_seconds())
            doc["last_tick"] = now.isoformat()
        if what:
            doc["last_bad"] = {"at": now.isoformat(), "what": what}
            doc["first_tick"], doc["max_gap_s"] = now.isoformat(), 0
            doc["last_reset"] = {"at": now.isoformat(), "what": what}
        write_private(paths, LEDGER, doc)


def finish_tick(paths, result: int, failed: list[str]) -> None:
    """Record host errors as well as the project checks that check-all ran."""
    journal = load_journal(paths)
    if state(journal) not in (State.APPLIED, State.COMMITTING):
        return
    from boxmunge.userns.autocommit import fresh_health
    from boxmunge.userns.soak_faults import running_faults
    bad = fresh_health(paths)
    bad.extend(running_faults(paths, journal))
    if result:
        bad.append("check-all: " + (", ".join(failed) if failed else f"status {result}"))
    record_tick(paths, bad)
