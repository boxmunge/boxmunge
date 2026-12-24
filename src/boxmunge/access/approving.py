# SPDX-License-Identifier: Apache-2.0
"""The owner's decision on a request: approve it, once, or deny it. Root only.

Two callers reach this: the gate, after a passkey that may approve, and the
supervisor. Both bind the decision to what was shown: the hash of the request
and the revision of the access file. Anything else is refused.

The order is: check, write the one-use marker with the receipt, change the
access file, write `used`. A stop after the marker therefore never lets the
approval run again. `settle` then finds the record and looks for the ids it was
to make. If they are there, the approval was used. If not, nothing was granted,
the request is voided, and the owner is told to have it asked again.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from boxmunge import plugin_policy
from boxmunge.access import request_kinds, requests, store
from boxmunge.access.granting import notice, write_ssh_keys
from boxmunge.access.ids import AccessFileError, IdKind, format_time, mint, service_id
from boxmunge.access.requests import Request, RequestError
from boxmunge.access.schema import ACCESS_MAX_BYTES, AccessFile
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import record_outcome
from boxmunge.crashpoint import crash_point

APPROVE_ACTION, DENY_ACTION = "access.approve", "access.deny"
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
    for _ in range(3):                         # one revision for what is read and what is bound
        before = revision(paths)
        view = store.load_view(paths)
        if revision(paths) == before:
            return [Shown(row, row.hash, before, request_kinds.describe(view, row),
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
    with requests.ledger(paths) as held:
        _settle(paths, held)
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
            _settle(paths, held)
            raise
        crash_point("access-request-applied")
        done = held.end(held.get(id), requests.USED, "approved, and the change is made")
        record_outcome(audit, paths, _record(done, receipt, owner, APPROVE_ACTION, "succeeded"))
    notice(paths, "access request approved", _told(done))
    return done, write_ssh_keys(paths) if row.kind == request_kinds.CREDENTIAL else None


def _same(paths, row: Request, hash: str, shown_revision: str) -> None:
    if row.hash != hash:
        raise Stale("This is not the request that was shown. Look at it again, then approve it.")
    if revision(paths) != shown_revision:
        raise Stale("Who has access on this box changed since the request was shown. "
                    "Nothing was approved. Look at it again, then approve it.")


def deny(paths, id: str, approver: Approver) -> Request:
    with requests.ledger(paths) as held:
        _settle(paths, held)
        row = held.pending(id)
        owner = store.read_access(paths).owner
        receipt = {"id": None, "approver": {"principal": owner, "via": approver.via, "passkey": approver.passkey}}
        AuditLog(paths.audit_log, create=False).append(_record(row, receipt, owner, DENY_ACTION, "succeeded"))
        return held.end(row, requests.DENIED, "the owner said no")


def _told(row: Request) -> str:
    params = row.params
    if params["change"] == "plugin":
        return f"Plugin {params['plugin']} on {params['project']}: level {params['level']} ({row.id})."
    return f"{params.get('label', 'A key holder')}: {params['preset']} on {params['project']} ({row.id})."


# --- approvals that were cut short ------------------------------------------------

def settle(paths) -> list[Request]:
    """Finish the record of every approval that was cut short. The ones it ended."""
    if not any(row.state == requests.APPROVED for row in requests.listing(paths, store.now())):
        return []
    with requests.ledger(paths) as held:
        return _settle(paths, held)


def _settle(paths, held: requests.Ledger) -> list[Request]:
    ended = []
    for row in held.interrupted():
        view = store.load_view(paths)
        if view.ledger.fault:
            raise AccessFileError(view.ledger.fault)
        revoked = {entry.id for entry in view.ledger.entries}
        made = bool(set(row.adds) & (_ids(view.access) | revoked)) if row.adds else bool(set(row.ends) & revoked)
        reason = "approved, and the change is made" if made else CUT_SHORT
        if not made and set(row.ends) & revoked:
            reason += "; the access it was to replace has ended"
        done = held.end(row, requests.USED if made else requests.VOIDED, reason)
        record_outcome(AuditLog(paths.audit_log, create=False), paths, _record(
            done, dict(row.receipt), view.access.owner, APPROVE_ACTION, "succeeded" if made else "failed",
            message=f"settled after an interruption: {reason}"))
        if not made:
            notice(paths, "an approved request was not carried out", f"{_told(done)} {CUT_SHORT}.")
        elif row.kind == request_kinds.CREDENTIAL:
            write_ssh_keys(paths)
        ended.append(done)
    return ended
