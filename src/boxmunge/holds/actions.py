# SPDX-License-Identifier: Apache-2.0
"""Starting, renewing and ending a hold: each one audited, then recorded.

Every change is first written to the action audit log as `accepted`; if
that fails, the record is not touched and AuditFailed is raised. Then the
record changes under its lock, and the outcome (`succeeded` or `failed`) is
audited too. A change that is recorded but whose outcome could not be
audited raises AuditFailed carrying the hold as recorded (`result`): the
hold changed, the log lacks its outcome.

logs/audit.jsonl is the deploy user's file (mode 0640), and the deploy user
must not learn what a hold is about, so its entries carry the hold's id, the
scope's kind (box or project), the sources and the operator, plus an HMAC
of the reason and project name (details_hmac, see details_digest): root's
record holds those in clear text, and the digest ties the two together.

The `hold` command makes each change under the retention run's lock
(log_bounds.apply.bounds_lock), so no run prunes on a hold state older than
the one the command reports.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from boxmunge.holds import store
from boxmunge.holds.model import Hold, HoldError, check_id
from boxmunge.paths import BoxPaths
from boxmunge.ulid import generate_ulid

ACTION = {"start": "retention.hold_start", "renew": "retention.hold_renew",
          "end": "retention.hold_end"}


class AuditFailed(Exception):
    """`result`: the hold as recorded when the change was made but its
    outcome could not be audited; None when nothing changed."""
    def __init__(self, message: str, *, result: Hold | None = None) -> None:
        super().__init__(message)
        self.result = result


def details_digest(hold: Hold) -> str:
    """HMAC-SHA-256 of the reason and project, keyed by the hold's random salt,
    which only root's record holds: the deploy user, who can read the audit
    log, cannot test guesses against it."""
    text = json.dumps({"reason": hold.reason, "project": hold.project}, sort_keys=True,
                      ensure_ascii=False)
    return hmac.new(bytes.fromhex(hold.salt), text.encode(), hashlib.sha256).hexdigest()


def _params(hold: Hold, who: Mapping[str, Any]) -> dict[str, Any]:
    return {"id": hold.id, "scope": "box" if hold.project is None else "project",
            "sources": list(hold.sources), "sudo_user": who.get("sudo_user"),
            "sudo_uid": who.get("sudo_uid"), "details_hmac": details_digest(hold)}


@dataclass
class Auditor:
    """Appends to logs/audit.jsonl as the supervisor operator (the command is root's)."""
    paths: BoxPaths

    def __call__(self, action: str, outcome: str, params: dict[str, Any],
                 message: str | None = None) -> None:
        from boxmunge.api.audit import AuditLog, audit_record
        from boxmunge.api.principal import SUPERVISOR_VIA, Principal
        AuditLog(self.paths.audit_log, create=False).append(audit_record(
            Principal.operator(SUPERVISOR_VIA).id, action, outcome, params=params,
            message=message))


def _audited(paths: BoxPaths, kind: str, hold: Hold, who: Mapping[str, Any],
             change, audit=None) -> Hold:
    """Audit `accepted`, run `change()` (which records), audit the outcome."""
    from boxmunge.api.audit import AuditError
    audit = audit or Auditor(paths)
    params = _params(hold, who)
    try:
        audit(ACTION[kind], "accepted", params)
    except AuditError as e:
        raise AuditFailed(f"nothing changed: the audit log could not record it: {e}") from e
    try:
        result = change()
    except BaseException as e:
        try:
            audit(ACTION[kind], "failed", params, f"{type(e).__name__}: {e}")
        except AuditError as again:
            raise AuditFailed(f"the change failed ({type(e).__name__}: {e}) and its failure "
                              f"was not recorded in the audit log either: {again}") from e
        raise
    try:
        audit(ACTION[kind], "succeeded", params)
    except AuditError as e:
        raise AuditFailed(f"hold {result.id} was changed, but the audit log could not record "
                          f"that it succeeded: {e}", result=result) from e
    return result


def start(paths: BoxPaths, *, reason: str, project: str | None, sources: tuple[str, ...],
          who: dict[str, Any], now: datetime | None = None, audit=None) -> Hold:
    """Record a new hold. Inputs are checked by the caller (model)."""
    now = now or datetime.now(timezone.utc)
    store.load(paths)            # a record that cannot be read refuses before the audit
    hold = Hold(generate_ulid(), reason, project, sources, who, now)

    def change() -> Hold:
        with store.locked(paths):
            holds = store.load(paths)
            store.save(paths, holds + (hold,))
        return hold
    return _audited(paths, "start", hold, who, change, audit)


def _find(holds: tuple[Hold, ...], hold_id: str) -> Hold:
    for hold in holds:
        if hold.id == hold_id:
            if not hold.open:
                raise HoldError(f"hold {hold_id} ended on {hold.ended_at:%Y-%m-%d}; start a "
                                f"new one to keep the logs again")
            return hold
    raise HoldError(f"no hold {hold_id}; `sudo boxmunge-server hold list` shows the open ones")


def current(paths: BoxPaths, hold_id: str) -> Hold:
    """The open hold `hold_id`. Raises HoldError or HoldStateError."""
    return _find(store.load(paths), check_id(hold_id))


def _replace(paths: BoxPaths, hold_id: str, kind: str, who: dict[str, Any], now: datetime,
             audit) -> Hold:
    before = current(paths, hold_id)

    def change() -> Hold:
        with store.locked(paths):
            holds = store.load(paths)
            old = _find(holds, hold_id)        # still open under the lock
            # A clock stepped back since the last change must not write a time
            # before it: the record would then never load again.
            at = max(now, old.clock)
            new = old.renewed(at, who) if kind == "renew" else old.ended(at, who)
            Hold.from_doc(new.to_doc(), at)    # only what a later load accepts is saved
            store.save(paths, tuple(new if h.id == hold_id else h for h in holds))
        return new
    return _audited(paths, kind, before, who, change, audit)


def renew(paths: BoxPaths, hold_id: str, *, who: dict[str, Any],
          now: datetime | None = None, audit=None) -> Hold:
    return _replace(paths, hold_id, "renew", who, now or datetime.now(timezone.utc), audit)


def end(paths: BoxPaths, hold_id: str, *, who: dict[str, Any],
        now: datetime | None = None, audit=None) -> Hold:
    return _replace(paths, hold_id, "end", who, now or datetime.now(timezone.utc), audit)


def operator(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    from boxmunge.holds.model import who_from_env
    return who_from_env(os.environ if environ is None else environ, os.geteuid())
