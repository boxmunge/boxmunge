# SPDX-License-Identifier: Apache-2.0
"""The tombstone file: what was revoked, as a chain that only grows.

Each line is one revocation and carries the hash of the line before it. The
access file records the newest hash it knows (the head), so a file that was cut
short or changed is noticed. Pure functions over bytes; the store does the
opening, locking and writing.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from boxmunge.access.ids import (
    ACCESS_FILE, FINGERPRINT_RE, AccessFileError, IdKind, check_id, format_time, is_id, is_service_id, one_of,
    text, time_text,
)
from boxmunge.closed_manifest import check_fields, shown

TOMBSTONES_FILE = "/var/lib/boxmunge/access/access-tombstones.jsonl"
TOMBSTONES_MAX_BYTES = 4 * 1024 * 1024
GENESIS = "sha256:" + "0" * 64                 # the head before any tombstone
REPAIR_COMMAND = "sudo boxmunge-server access verify --repair"

_TOMBSTONE_KINDS = {kind.name.lower(): kind for kind in (
    IdKind.CREDENTIAL, IdKind.GRANT, IdKind.PRINCIPAL, IdKind.PROJECT, IdKind.PAIRING)}


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class Tombstone:
    seq: int
    kind: str
    id: str
    fingerprint: str | None      # a credential's; absent from the line otherwise
    revoked_at: str
    by: str
    reason: str
    prev: str
    hash: str

    @property
    def line(self) -> bytes:
        """The whole line to append, newline included."""
        return _canonical({key: value for key, value in vars(self).items() if value is not None}) + b"\n"


def _tombstone(record: dict, seq: int, prev: str) -> Tombstone:
    """*record*, without its hash, checked as entry *seq* after *prev*."""
    kind = one_of(tuple(_TOMBSTONE_KINDS))(record.get("kind"), "kind")
    names = ["seq", "kind", "id", "revoked_at", "by", "reason", "prev"]
    check_fields(record, "tombstone", names + (["fingerprint"] if kind == "credential" else []))
    if type(record["seq"]) is not int or record["seq"] != seq or record["prev"] != prev:
        raise ValueError("it does not follow the line before it")
    check_id(_TOMBSTONE_KINDS[kind], record["id"], "id")
    time_text(record["revoked_at"], "revoked_at")
    text(record["reason"], "reason")
    if not is_id(IdKind.PRINCIPAL, record["by"]) and not is_service_id(record["by"]):
        raise ValueError("by must be a principal id or a platform service.")
    fingerprint = record.get("fingerprint")
    if kind == "credential" and (not isinstance(fingerprint, str) or not FINGERPRINT_RE.fullmatch(fingerprint)):
        raise ValueError("fingerprint must be a SHA256 key fingerprint.")
    digest = "sha256:" + hashlib.sha256(_canonical(record)).hexdigest()
    return Tombstone(**{"fingerprint": None, **record}, hash=digest)


@dataclass(frozen=True)
class Ledger:
    """The tombstones that verified, and what is wrong with the rest, if anything."""
    entries: tuple[Tombstone, ...]
    pending: int = 0             # entries newer than the recorded head
    fault: str | None = None

    @property
    def head(self) -> str:
        return self.entries[-1].hash if self.entries else GENESIS


def read_ledger(data: bytes | None, head: str, *, unreadable: str | None = None) -> Ledger:
    """The tombstone file's bytes checked against the head in the access file.

    *data* is None for a missing file; *unreadable* is why it could not be read.
    Entries that verify always apply, a fault or not: they can only revoke.
    """
    def fault(entries, problem):
        return Ledger(tuple(entries), 0, f"{problem} The owner repairs it with: {REPAIR_COMMAND}")

    if unreadable is not None:
        return fault((), f"{TOMBSTONES_FILE} cannot be read ({unreadable}).")
    if data is None:
        if head == GENESIS:
            return Ledger(())
        return fault((), f"{TOMBSTONES_FILE} is missing, but {ACCESS_FILE} records revocations.")
    if len(data) > TOMBSTONES_MAX_BYTES:
        return fault((), f"{TOMBSTONES_FILE} is over {TOMBSTONES_MAX_BYTES} bytes.")
    entries, last = [], GENESIS
    for seq, line in enumerate(data.splitlines(keepends=True), 1):
        try:
            record = json.loads(line)
            digest = record.pop("hash")
            entry = _tombstone(record, seq, last)
            if entry.hash != digest or entry.line != line:
                raise ValueError("its hash or form is wrong")
        except (ValueError, KeyError, AttributeError, TypeError, RecursionError) as exc:
            return fault(entries, f"{TOMBSTONES_FILE} is corrupt at line {seq} ({shown(exc)}).")
        entries.append(entry)
        last = entry.hash
    chain = [GENESIS, *(entry.hash for entry in entries)]
    if head not in chain:
        return fault(entries, f"{ACCESS_FILE} and {TOMBSTONES_FILE} do not match: the recorded head is not "
                              "in the file.")
    return Ledger(tuple(entries), len(entries) - chain.index(head))


def next_tombstone(ledger: Ledger, *, kind: str, id: str, by: str, reason: str, revoked_at: datetime,
                   fingerprint: str | None = None) -> Tombstone:
    """The entry that follows *ledger*; its hash is the head to record."""
    if ledger.fault:
        raise AccessFileError(f"Nothing was revoked. {ledger.fault}")
    if any(entry.id == id for entry in ledger.entries):
        raise AccessFileError(f"{id} is already revoked.")
    seq = len(ledger.entries) + 1
    record = {"seq": seq, "kind": kind, "id": id, "revoked_at": format_time(revoked_at), "by": by,
              "reason": reason, "prev": ledger.head}
    entry = _tombstone(record | ({} if fingerprint is None else {"fingerprint": fingerprint}), seq, ledger.head)
    if sum(len(item.line) for item in (*ledger.entries, entry)) > TOMBSTONES_MAX_BYTES:
        raise AccessFileError(f"Nothing was revoked: {TOMBSTONES_FILE} would pass {TOMBSTONES_MAX_BYTES} bytes.")
    return entry
