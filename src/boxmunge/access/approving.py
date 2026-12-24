# SPDX-License-Identifier: Apache-2.0
"""The owner's decision on a request: approve it, once, or deny it. Root only.

Two callers reach this: the gate, after a passkey that may approve, and the
supervisor. Both bind the decision to what was shown: the hash of the request
and the revision of the access file. Anything else is refused.

The order is: check, write the one-use marker with the receipt, change the
access file, write the SSH keys, write `used`. A stop after the marker therefore never lets the
approval run again. `settle` then finds the record and looks for the ids it was
to make. If they are there, the approval was used. If not, nothing was granted,
the request is voided, and the owner is told to have it asked again. Root's health
tick settles too, so nobody has to come by. Notices go out when the lock is free.
"""
from __future__ import annotations

import hashlib
import os
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Iterator

from boxmunge import plugin_policy, plugin_store
from boxmunge.access import request_kinds, requests, store
from boxmunge.access.granting import KEYS_NOT_WRITTEN, notice, render_keys
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint, service_id
from boxmunge.access.requests import Request, RequestError
from boxmunge.access.schema import ACCESS_MAX_BYTES, AccessFile
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import record_outcome
from boxmunge.crashpoint import crash_point

APPROVE_ACTION, DENY_ACTION = "access.approve", "access.deny"
APPROVED = "access request approved"
APPROVE_COMMAND = "sudo boxmunge-server access approve"
CUT_SHORT = "the box stopped before the change was finished, so nothing was granted; ask again"


class Stale(RequestError):
    """What was shown is no longer what would be approved."""


@dataclass(frozen=True)
class Approver:
    via: str                                   # "gate" or "supervisor"
    passkey: str | None = None

    def __post_init__(self):
        if (self.via, self.passkey is None) not in (("gate", False), ("supervisor", True)):
            raise ValueError("An approval comes from a passkey in the gate, or from the supervisor.")


@dataclass(frozen=True)
class Shown:
    """One waiting request as an owner sees it, and what an approval of it is bound to."""
    request: Request
    hash: str
    revision: str
    lines: list[tuple[str, Any]]               # request_kinds.describe
    refusal: str | None                        # why it cannot be approved as things stand


def revision(paths) -> str:
    """The access file as it is on disk."""
    directory = plugin_policy._open_config(paths)
    try:
        return "sha256:" + hashlib.sha256(store._read(directory, paths.access_file, ACCESS_MAX_BYTES, None)).hexdigest()
    finally:
        os.close(directory)


def show(paths, id: str, now: datetime | None = None) -> Shown:
    """One waiting request. RequestError when it is not waiting any more."""
    now = now or store.now()
    row = next((row for row in requests.listing(paths, now) if row.id == id), None)
    if row is None:
        raise RequestError(f"There is no request {id}.")
    if row.state != requests.PENDING:
        raise RequestError(f"Request {id} is {row.state}" + (f": {row.reason}." if row.reason else "."))
    return _shown(paths, [row], now)[0]


def waiting(paths, now: datetime | None = None) -> list[Shown]:
    now = now or store.now()
    return _shown(paths, [row for row in requests.listing(paths, now) if row.state == requests.PENDING], now)


def _shown(paths, rows: list[Request], now: datetime) -> list[Shown]:
    plugins = plugin_store.installed(paths) if any(row.kind == request_kinds.PLUGIN for row in rows) else {}
    for _ in range(3):                         # one revision for what is read and what is bound
        before = revision(paths)
        view = store.load_view(paths)
        if revision(paths) == before:
            return [Shown(row, row.hash, before, request_kinds.describe(view, row, plugins),
                          request_kinds.refusal(view, row, now)) for row in rows]
    raise AccessFileError("The access file keeps changing. Try again in a moment.")


def _ids(access: AccessFile) -> set[str]:
    return ({row.id for row in access.projects.values()} | set(access.principals) | set(access.credentials)
            | {row.id for row in access.grants})


def _record(row: Request, receipt: dict[str, Any], owner: str, action: str, outcome: str, *,
            message: str | None = None) -> dict[str, Any]:
    via = receipt["approver"]["via"]
    return audit_record(row.principal, action, outcome, params={"request": row.asked(), "receipt": receipt},
                        credential=row.credential, via=via, approver=owner, receipt=receipt["id"], message=message,
                        executor=service_id("gate") if via == "gate" else None)


def approve(paths, id: str, approver: Approver, *, hash: str, revision: str) -> tuple[Request, str | None]:
    """Make the change, once. The request as it ended, which is `used`, and what
    went wrong with writing the SSH keys, if anything did."""
    shown_revision = revision
    audit = AuditLog(paths.audit_log, create=False)
    with _deciding(paths, approver.via) as deciding:
        held = deciding.held
        row = held.pending(id)
        _same(paths, row, hash, shown_revision)
        owner = store.read_access(paths).owner
        receipt = {"id": mint(IdKind.RECEIPT), "request": row.id, "action": row.kind, "request_hash": row.hash,
                   "principal": row.principal, "credential": row.credential, "revision": shown_revision,
                   "approver": {"principal": owner, "via": approver.via, "passkey": approver.passkey},
                   "approved_at": format_time(held.now), "expires_at": row.expires_at}
        audit.append(_record(row, receipt, owner, APPROVE_ACTION, "accepted"))

        def mutate(work) -> None:
            _same(paths, row, hash, shown_revision)            # nobody can change the file from here on
            before, earlier = _ids(work.access), len(work.tombstones)
            request_kinds.apply(work, paths, row, receipt["id"])
            held.put(replace(row, state=requests.APPROVED, decided_at=format_time(held.now), receipt=receipt,
                             adds=tuple(sorted(_ids(work.access) - before)),
                             ends=tuple(entry.id for entry in work.tombstones[earlier:])))
            crash_point("access-request-marked")
        try:
            store.change(paths, mutate)
        except Exception as exc:
            record_outcome(audit, paths, _record(row, receipt, owner, APPROVE_ACTION, "failed", message=str(exc)))
            deciding.settle()
            raise
        crash_point("access-request-applied")
        problem = deciding.write_keys(row)
        done = held.end(held.get(id), requests.USED, "approved, and the change is made")
        record_outcome(audit, paths, _record(done, receipt, owner, APPROVE_ACTION, "succeeded"))
        deciding.tell(APPROVED, _told(done))
    return done, problem


def _same(paths, row: Request, hash: str, shown_revision: str) -> None:
    if row.hash != hash:
        raise Stale("This is not the request that was shown. Look at it again, then approve it.")
    if revision(paths) != shown_revision:
        raise Stale("Who has access on this box changed since the request was shown. "
                    "Nothing was approved. Look at it again, then approve it.")


def deny(paths, id: str, approver: Approver) -> Request:
    with _deciding(paths, approver.via) as deciding:
        held = deciding.held
        row = held.pending(id)
        owner = store.read_access(paths).owner
        receipt = {"id": None, "approver": {"principal": owner, "via": approver.via, "passkey": approver.passkey}}
        AuditLog(paths.audit_log, create=False).append(_record(row, receipt, owner, DENY_ACTION, "succeeded"))
        return held.end(row, requests.DENIED, "the owner said no")


def _told(row: Request) -> str:
    params = row.params
    if params["change"] == "plugin":
        return f"Plugin {params['plugin']} on {params['project']}: level {params['level']} ({row.id})."
    who = str(request_kinds.Quoted.of(params["label"])) if "label" in params else "A key holder"
    return f"{who}: {params['preset']} on {params['project']} ({row.id})."


# --- approvals that were cut short ------------------------------------------------

def settle(paths, via: str | None = None, *, wait: float | None = None) -> list[Request]:
    """Finish the record of every approval that was cut short. The ones it ended.

    An approval in progress holds the lock, so whatever is found with it free was cut
    short. With *wait*, a lock not free in that many seconds is a TimeoutError, and
    what was not ended yet stays for the next call.
    """
    if not any(row.state == requests.APPROVED for row in requests.listing(paths, store.now())):
        return []
    with _deciding(paths, via, wait) as deciding:
        return deciding.ended


def tick(paths) -> None:
    """Root's health tick. It leaves an approval in progress alone, and comes back in five minutes."""
    try:
        settle(paths, wait=0)
    except TimeoutError:
        pass


@contextmanager
def _deciding(paths, via: str | None, wait: float | None = None) -> Iterator[_Deciding]:
    """The requests under their lock, with every approval that was cut short ended first."""
    notices: list[tuple[str, str]] = []
    try:
        with requests.ledger(paths, wait=requests.LOCK_SECONDS if wait is None else wait) as held:
            deciding = _Deciding(paths, held, via, wait, notices)
            deciding.settle()
            yield deciding
    finally:
        for title, body in notices:            # a channel can take seconds, so not under the lock
            notice(paths, title, body)


@dataclass
class _Deciding:
    paths: Any
    held: requests.Ledger
    via: str | None                            # as render_keys takes it, and wait
    wait: float | None
    notices: list[tuple[str, str]]
    ended: list[Request] = field(default_factory=list)

    def tell(self, title: str, body: str) -> None:
        self.notices.append((title, body))

    def write_keys(self, row: Request) -> str | None:
        """After a change that is made, and before it is recorded as finished: a stop
        in between leaves it to `settle`, which then writes them."""
        if row.kind != request_kinds.CREDENTIAL:
            return None
        if problem := render_keys(self.paths, via=self.via, wait=self.wait):
            self.tell(KEYS_NOT_WRITTEN, problem)
        return problem

    def settle(self) -> None:
        paths = self.paths
        for row in self.held.interrupted():
            view = store.load_view(paths)
            if view.ledger.fault:
                raise AccessFileError(view.ledger.fault)
            revoked = {entry.id for entry in view.ledger.entries}
            made = bool(set(row.adds) & (_ids(view.access) | revoked)) if row.adds else bool(set(row.ends) & revoked)
            reason = "approved, and the change is made" if made else CUT_SHORT
            if not made and set(row.ends) & revoked:
                reason += "; the access it was to replace has ended"
            if made:
                self.write_keys(row)
            done = self.held.end(row, requests.USED if made else requests.VOIDED, reason)
            record_outcome(AuditLog(paths.audit_log, create=False), paths, _record(
                done, dict(row.receipt), view.access.owner, APPROVE_ACTION, "succeeded" if made else "failed",
                message=f"settled after an interruption: {reason}"))
            if made:
                self.tell(APPROVED, _told(done))
            else:
                self.tell("an approved request was not carried out", f"{_told(done)} {CUT_SHORT}.")
            self.ended.append(done)
