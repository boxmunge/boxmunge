# SPDX-License-Identifier: Apache-2.0
"""The tombstone file: what was revoked, as a chain that only grows.

Each line is one revocation and carries the hash of the line before it. The
access file records the newest hash it knows (the head), so a file that was cut
short or changed is noticed. Pure functions over bytes; the store does the
opening, locking and writing.

A line written by a later release may have a kind or fields unknown here. It
still counts, by its id and by its key if it has one, and is kept.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any, Mapping

from boxmunge.access.ids import (
    ACCESS_FILE, AccessFileError, IdKind, check_id, format_time, is_id, is_service_id, nonempty,
    one_of, text, time_text,
)
from boxmunge.closed_manifest import shown

TOMBSTONES_FILE = "/var/lib/boxmunge/access/access-tombstones.jsonl"
TOMBSTONES_MAX_BYTES = 4 * 1024 * 1024
GENESIS = "sha256:" + "0" * 64                 # the head before any tombstone
REPAIR_COMMAND = "sudo boxmunge-server access verify --repair"

_TOMBSTONE_KINDS = {kind.name.lower(): kind for kind in (
    IdKind.CREDENTIAL, IdKind.GRANT, IdKind.PRINCIPAL, IdKind.PROJECT, IdKind.PAIRING)}
_BY = "by must be a principal id or a platform service."
_KEY = ("fingerprint", "public_key")
_REQUIRED = ("seq", "kind", "id", "revoked_at", "by", "reason", "prev")


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class Tombstone:
    seq: int
    kind: str
    id: str
    fingerprint: str | None      # a credential's, as is the next; absent from the line otherwise
    public_key: str | None
    revoked_at: str
    by: str
    reason: str
    prev: str
    hash: str
    extra: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))   # what a later release wrote

    @property
    def line(self) -> bytes:
        """The whole line to append, newline included."""
        known = {key: value for key, value in vars(self).items() if key != "extra" and value is not None}
        return _canonical(known | dict(self.extra)) + b"\n"


def _tombstone(record: dict, seq: int, prev: str) -> Tombstone:
    """*record*, without its hash, checked as entry *seq* after *prev*."""
    missing = [name for name in _REQUIRED if name not in record]
    if missing:
        raise ValueError(f"it has no {missing[0]}")
    if type(record["seq"]) is not int or record["seq"] != seq or record["prev"] != prev:
        raise ValueError("it does not follow the line before it")
    kind = text(record["kind"], "kind")
    if kind in _TOMBSTONE_KINDS:
        check_id(_TOMBSTONE_KINDS[kind], record["id"], "id")
    text(record["id"], "id")
    time_text(record["revoked_at"], "revoked_at")
    text(record["reason"], "reason")
    # Any service counts here: a later release may have more of them.
    if not is_id(IdKind.PRINCIPAL, record["by"]) and not text(record["by"], "by").startswith("svc:"):
        raise ValueError(_BY)
    if kind == "credential":                   # both as the access file had them; compared as they are
        text(record.get("fingerprint"), "fingerprint")
        nonempty(record.get("public_key"), "public_key")
    digest = "sha256:" + hashlib.sha256(_canonical(record)).hexdigest()
    known = {name: record[name] for name in _REQUIRED}
    known |= {name: record[name] if isinstance(record.get(name), str) else None for name in _KEY}
    kept = {name: value for name, value in record.items() if known.get(name) is None}
    return Tombstone(**known, hash=digest, extra=MappingProxyType(kept))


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
                   fingerprint: str | None = None, public_key: str | None = None) -> Tombstone:
    """The entry that follows *ledger*; its hash is the head to record."""
    if ledger.fault:
        raise AccessFileError(f"Nothing was revoked. {ledger.fault}")
    if one_of(tuple(_TOMBSTONE_KINDS))(kind, "kind") != "credential" and (fingerprint or public_key):
        raise ValueError("fingerprint and public_key belong to a credential only.")
    if not is_id(IdKind.PRINCIPAL, by) and not is_service_id(by):
        raise ValueError(_BY)
    if any(entry.id == id for entry in ledger.entries):
        raise AccessFileError(f"{id} is already revoked.")
    seq = len(ledger.entries) + 1
    record = {"seq": seq, "kind": kind, "id": id, "revoked_at": format_time(revoked_at), "by": by,
              "reason": reason, "prev": ledger.head}
    key = {name: value for name, value in zip(_KEY, (fingerprint, public_key)) if value is not None}
    entry = _tombstone(record | key, seq, ledger.head)
    if sum(len(item.line) for item in (*ledger.entries, entry)) > TOMBSTONES_MAX_BYTES:
        raise AccessFileError(f"Nothing was revoked: {TOMBSTONES_FILE} would pass {TOMBSTONES_MAX_BYTES} bytes.")
    return entry
