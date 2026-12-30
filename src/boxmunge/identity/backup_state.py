# SPDX-License-Identifier: Apache-2.0
"""What the identity backup modules share: the state record, times, reading export files, errors."""
from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone

from boxmunge.identity import host_paths
from boxmunge.identity.journal_copies import JournalCopyError

JOURNAL_LIMIT = 256 * 1024 * 1024
STATE = "state.json"
NOT_READY = ("awaiting_finalise", "store_too_new", "store_not_migrated", "journal_too_new",
             "start_up_failed")
LOCK_WAIT = 15 * 60         # a shipping tick that is copying off-box finishes well inside this
BROKEN_COPY = "broken_copy"      # an error's kind: the journal doesn't extend the last copy kept
LOST_INSTANCE = "lost_instance"  # an error's kind: the instance journal lacks the newest entry this box saw


def empty_state() -> dict:
    return {"schema_version": 1, "realms": {}, "last_export_at": None, "unshipped": [], "errors": [],
            "failures": [], "sync_error": None, "sync_warnings": [], "offbox": False, "offbox_latest": {},
            "offbox_head": {}, "offbox_extra": {}, "uploaded": [], "unnamed": None}


def rfc3339(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def stamp_time(file: str) -> str:
    """The RFC 3339 time of an export file's `<UTC yyyymmddThhmmssZ>` stamp."""
    stamp = file.split(".", 1)[0].rsplit("-", 1)[1]
    return rfc3339(datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))


def hash_fd(fd: int) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    digest, size = hashlib.sha256(), 0
    while chunk := os.read(fd, 1 << 20):
        digest.update(chunk)
        size += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest(), size


def read_all(fd: int, what: str) -> bytes:
    chunks, size = [], 0
    while chunk := os.read(fd, 1 << 20):
        chunks.append(chunk)
        size += len(chunk)
        if size > JOURNAL_LIMIT:
            raise JournalCopyError(f"{what} is larger than {JOURNAL_LIMIT} bytes")
    os.lseek(fd, 0, os.SEEK_SET)
    return b"".join(chunks)


class CollectError(Exception):
    """An exported file isn't what the identity service said it wrote."""


class UnnamedJournals(CollectError):
    """journal.export held realm journals that can't be named; every other one was stored
    (`exported`, as export_journals returns it). `conflicts` maps each id the sources
    disagree on to {name: [the sources that gave it]}; the other ids no source names."""

    def __init__(self, paths, realm_ids: list[str], exported: dict[str, dict],
                 conflicts: dict[str, dict[str, list[str]]] | None = None):
        self.realm_ids, self.exported, self.conflicts = realm_ids, exported, dict(conflicts or {})
        disputed = [rid for rid in realm_ids if rid in self.conflicts]
        gaps = [rid for rid in realm_ids if rid not in self.conflicts]
        parts = []
        if disputed:
            claims = "; ".join(f"{rid} is named " + ", ".join(
                f"{name} by {' and '.join(sources)}" for name, sources in sorted(self.conflicts[rid].items()))
                for rid in disputed)
            parts.append(f"The identity service exported the journal of realm {', '.join(disputed)}, a realm it no "
                         f"longer lists, and this box's sources disagree on its name ({claims}). A name one live "
                         f"realm holds, or two names for one realm, or one name for two realms, is never used: "
                         f"two realms' journals in one directory would break each other's copies. Find which "
                         f"record is wrong (realms.json is rebuilt by identity reconcile; a stray directory under "
                         f"identity/backups is not one boxmunge writes).")
        if gaps:
            parts.append(f"The identity service exported the journal of realm {', '.join(gaps)}, a realm it no "
                         f"longer lists and that neither this box's records (realms.json, the identity backups) "
                         f"nor the identity service's own instance journal name. Its instance journal names "
                         f"every realm it created, so a gap there means that journal was replaced or damaged: "
                         f"check boxmunge health's identity row for a journal error.")
        where = ", ".join(str(host_paths.journal_dir(paths) / f"{rid}.jsonl") for rid in realm_ids)
        super().__init__(" ".join(parts) + f" Every other journal was stored and copied; this one is not copied "
                         f"off the box, and it repeats at every run. The identity service still keeps it at "
                         f"{where}, and nothing in it is lost while the box is. Fix: copy that file off the box "
                         f"now (as root), so a lost box doesn't lose it.")
