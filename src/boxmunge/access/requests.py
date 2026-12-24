# SPDX-License-Identifier: Apache-2.0
"""What has been asked for, and what became of it: `access/requests.jsonl`.

One JSON object per line. Root writes the file whole, by atomic replace and with
a sync, under the request lock; deploy reads it. It lies beside the tombstones,
outside every stash, backup and restore set, so an older copy never comes back.

A request moves one way:

  pending -> approved -> used       the change is made
  pending -> approved -> voided     the change was not made; ask again
  pending -> denied | expired | voided

`approved` is the one-use marker. It is on disk, with the receipt's id, before
the access file is touched. A record still in that state was cut short, and
`settle` says from the access file which way it ended. Nothing leaves a finished
state, and a request that is no longer in the file cannot be used either.
"""
from __future__ import annotations

import hashlib
import os
from contextlib import contextmanager
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta
from typing import Any, Iterator, Mapping

from boxmunge.access import store
from boxmunge.access.ids import AccessFileError, IdKind, check_id, format_time, mint, parse_time, text
from boxmunge.api.admission import canonical, parse
from boxmunge.fileutil import atomic_write_bytes

PENDING, APPROVED, DENIED, EXPIRED, USED, VOIDED = STATES = (
    "pending", "approved", "denied", "expired", "used", "voided")
PENDING_MAX = 64
PENDING_MAX_EACH = 16                          # one project key cannot fill the list for the others
FINISHED_MAX = 192                             # the audit log keeps every one
LIFETIME = timedelta(days=7)
TELL_EVERY = timedelta(hours=1)                # the owner hears of one principal's requests at most this often
READ_LIMIT = 2 * 1024 * 1024
LOCK = "access-requests.lock"
LOCK_SECONDS = 15


class RequestError(ValueError):
    """The request cannot be made or used. The text is for whoever asked."""


@dataclass(frozen=True)
class Request:
    id: str
    kind: str
    params: Mapping[str, Any]
    principal: str                             # who asked, and with which key
    credential: str
    created_at: str
    expires_at: str
    state: str = PENDING
    decided_at: str | None = None
    reason: str | None = None
    receipt: Mapping[str, Any] | None = None
    adds: tuple[str, ...] = field(default=())  # the access file ids the approved change makes
    ends: tuple[str, ...] = field(default=())  # and those it ends
    told_at: str | None = None                 # when the owner was sent a notice of it, if at all

    def __post_init__(self):
        check_id(IdKind.REQUEST, self.id, "id")
        check_id(IdKind.PRINCIPAL, self.principal, "principal")
        check_id(IdKind.CREDENTIAL, self.credential, "credential")
        parse_time(self.created_at, "created_at")
        parse_time(self.expires_at, "expires_at")
        if self.state not in STATES or not isinstance(self.kind, str) or not isinstance(self.params, dict):
            raise ValueError("a request needs a known state, a kind and its parameters")
        if self.decided_at is not None:
            parse_time(self.decided_at, "decided_at")
        if self.told_at is not None:
            parse_time(self.told_at, "told_at")
        if self.reason is not None:
            text(self.reason, "reason")
        if (self.state in (APPROVED, USED)) and not self.receipt:
            raise ValueError("an approved request needs its receipt")

    def asked(self) -> dict[str, Any]:
        """The canonical request: everything an approval is about."""
        return {name: getattr(self, name) for name in
                ("id", "kind", "params", "principal", "credential", "created_at", "expires_at")}

    @property
    def hash(self) -> str:
        return "sha256:" + hashlib.sha256(canonical(self.asked()).encode()).hexdigest()

    def seen(self, now: datetime) -> Request:
        """As it stands at *now*: a pending request past its date has expired."""
        if self.state == PENDING and now >= parse_time(self.expires_at):
            return replace(self, state=EXPIRED, decided_at=self.expires_at,
                           reason="nobody approved it in time")
        return self


_NAMES = {item.name for item in fields(Request)}


def _request(line: bytes) -> Request:
    row = parse(line)
    if not isinstance(row, dict) or set(row) != _NAMES:
        raise ValueError("unknown or missing fields")
    ids = {name: tuple(row[name]) if isinstance(row[name], list) else None for name in ("adds", "ends")}
    if None in ids.values() or not all(isinstance(id, str) for name in ids.values() for id in name):
        raise ValueError("adds and ends must be lists of ids")
    return Request(**row | ids)


def _load(paths, owner: int | None = None) -> list[Request]:
    try:
        directory = store._open_state(paths, owner)
        try:
            data = store._read(directory, paths.access_requests, READ_LIMIT, owner)
        finally:
            os.close(directory)
    except FileNotFoundError:
        return []
    try:
        if len(data) > READ_LIMIT:
            raise ValueError(f"it is over {READ_LIMIT} bytes")
        rows = [_request(line) for line in data.splitlines()]
        if len({row.id for row in rows}) != len(rows):
            raise ValueError("a request is in it twice")
        return rows
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise AccessFileError(f"{paths.access_requests} cannot be used: {exc}. No request can be made or approved. "
                              f"To start again, remove it as root; what was waiting must then be asked again.") from exc


def listing(paths, now: datetime, *, principal: str | None = None, owner: int | None = None) -> list[Request]:
    """Newest first, as they stand now; with *principal*, only what it asked for."""
    return [row.seen(now) for row in reversed(_load(paths, owner)) if principal in (None, row.principal)]


def waiting_count(paths) -> int | None:
    """How many wait for the owner, and nothing about them. None when the file cannot be used."""
    try:
        return sum(row.state == PENDING for row in listing(paths, store.now()))
    except (OSError, AccessFileError):
        return None


class Ledger:
    """The requests inside the lock. Every change is written before it returns."""

    def __init__(self, paths, now: datetime):
        self.paths, self.now = paths, now
        self.rows = _load(paths)

    def get(self, id: str) -> Request:
        row = next((row for row in self.rows if row.id == id), None)
        if row is None:
            raise RequestError(f"There is no request {id}.")
        return row

    def pending(self, id: str) -> Request:
        """The request, if it can still be decided."""
        row = self.get(id).seen(self.now)
        if row.state != PENDING:
            raise RequestError(f"Request {id} is {row.state}" + (f": {row.reason}." if row.reason else "."))
        return row

    def waiting(self, principal: str) -> list[Request]:
        return [row for row in self.rows if row.principal == principal and row.seen(self.now).state == PENDING]

    def _write(self) -> None:
        self.rows = [row.seen(self.now) for row in self.rows]
        finished = [row.id for row in self.rows if row.state not in (PENDING, APPROVED)]
        dropped = set(finished[:-FINISHED_MAX])
        self.rows = [row for row in self.rows if row.id not in dropped]
        store.ensure_state_directory(self.paths)
        data = "".join(canonical({name: getattr(row, name) for name in _NAMES}) + "\n" for row in self.rows)
        atomic_write_bytes(self.paths.access_requests, data.encode(), mode=store.PRIVATE_MODE,
                           owner=store.file_owner(), refuse_link=True)

    def put(self, row: Request) -> Request:
        """Replace the request of that id, on disk."""
        self.rows = [row if held.id == row.id else held for held in self.rows]
        self._write()
        return row

    def add(self, kind: str, params: dict[str, Any], principal: str, credential: str, *, bounded: bool) -> Request:
        """A new pending request, or the one that already asks for exactly this.
        *bounded* applies the limit for one principal. Its told_at says whether the
        owner is now to be told."""
        waiting = [row for row in self.rows if row.seen(self.now).state == PENDING]
        own = self.waiting(principal)
        for row in own:
            if (row.kind, row.params, row.credential) == (kind, params, credential):
                return row
        if len(waiting) >= PENDING_MAX:
            raise RequestError(f"{PENDING_MAX} requests are waiting on this box, which is the most it keeps. "
                               "The owner can approve or deny some of them.")
        if bounded and len(own) >= PENDING_MAX_EACH:
            raise RequestError(f"{PENDING_MAX_EACH} of your requests are waiting, which is the most one key holder "
                               "may have. Wait for the owner to decide some of them.")
        quiet = any(row.told_at and self.now < parse_time(row.told_at) + TELL_EVERY
                    for row in self.rows if row.principal == principal)
        row = Request(mint(IdKind.REQUEST), kind, params, principal, credential, format_time(self.now),
                      format_time(self.now + LIFETIME), told_at=None if quiet else format_time(self.now))
        self.rows.append(row)
        self._write()
        return row

    def end(self, row: Request, state: str, reason: str) -> Request:
        return self.put(replace(row, state=state, decided_at=format_time(self.now), reason=reason))

    def interrupted(self) -> Iterator[Request]:
        yield from [row for row in self.rows if row.state == APPROVED]


@contextmanager
def ledger(paths, now: datetime | None = None, *, wait: float = LOCK_SECONDS) -> Iterator[Ledger]:
    """The requests, under their lock. Take it before the lock of the access file, never after.
    TimeoutError when it is not free in *wait* seconds."""
    with store.consent_lock(paths, LOCK, timeout=wait):
        yield Ledger(paths, now or store.now())
