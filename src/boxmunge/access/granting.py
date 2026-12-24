# SPDX-License-Identifier: Apache-2.0
"""The owner's own changes: issue a project key, and revoke one. Root only.

Each writes an audit line before it starts and one when it ends, writes the SSH
keys, and sends one notice. `render_keys` is the only place that asks for the
keys to be written, here and for an approved request.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from boxmunge.access import edit, keys_file, render_unit, request_kinds, requests, store
from boxmunge.access.authority import Actor, require_owner, still_valid, supervisor
from boxmunge.access.ids import AccessFileError, IdKind, is_id, text
from boxmunge.access.schema import AgentPrincipal, PresetGrant
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import record_outcome

ISSUE_ACTION, REVOKE_ACTION, IMPORT_ACTION = "access.issue", "access.revoke", "access.import_keys"
KEYS_NOT_WRITTEN = "SSH keys not written"


@dataclass(frozen=True)
class Entry:
    """One change in the audit log: a line before it, and one with how it ended."""
    paths: Any
    actor: Actor
    action: str
    names: Mapping[str, str]                   # approver, receipt

    def _record(self, outcome: str, params: dict[str, Any], **more) -> dict[str, Any]:
        return audit_record(self.actor.principal, self.action, outcome, params=params, via=self.actor.via,
                            credential=self.actor.credential, **self.names, **more)

    def accepted(self, params: dict[str, Any]) -> None:
        AuditLog(self.paths.audit_log, create=False).append(self._record("accepted", params))

    def ended(self, outcome: str, params: dict[str, Any], message: str | None = None) -> None:
        record_outcome(AuditLog(self.paths.audit_log, create=False), self.paths,
                       self._record(outcome, params, message=message))


def render_keys(paths, *, via: str | None = None, wait: float | None = None) -> str | None:
    """Write deploy's SSH keys from the access file. Call it with the lock of the access file free.

    The change itself is in force whatever happens here, so what went wrong is
    returned, for whoever made the change and for the owner. *via* "gate" has the
    unit do it. With *wait*, a lock that is not free in time is the caller's: TimeoutError.
    """
    try:
        if via == "gate":
            render_unit.refresh(paths)
        else:
            keys_file.refresh(paths, timeout=wait)
    except (OSError, ValueError) as exc:
        if wait is not None and isinstance(exc, TimeoutError):
            raise
        return (f"The change is made, but deploy's SSH keys could not be written: {exc} A new key cannot sign in "
                f"yet, and a revoked one is refused by boxmunge itself. The supervisor account can run: "
                f"{keys_file.RENDER_COMMAND}")
    return None


def write_ssh_keys(paths) -> str | None:
    """`render_keys`, with a notice of what went wrong."""
    if problem := render_keys(paths):
        notice(paths, KEYS_NOT_WRITTEN, problem)
    return problem


def notice(paths, title: str, body: str) -> None:
    from boxmunge.notify import notify         # the alert channels load only when one is sent
    notify(paths, f"boxmunge: {title}", body, component="access")


def issue(paths, actor: Actor, values: dict[str, Any], *, reinstate: bool) -> dict[str, Any]:
    """A new project key, in force at once: its ids, and what went wrong with the SSH
    keys if anything did. *values* are those of a request for a key."""
    require_owner(actor, "add a key")
    _, params = request_kinds.check("key", values, store.now())
    entry = Entry(paths, actor, ISSUE_ACTION, {})
    logged = {**params, "reinstate": reinstate}
    entry.accepted(logged)
    made: list[tuple[str, str, str]] = []

    def mutate(work) -> None:
        still_valid(work.view, actor, work.now)
        if not reinstate or params["project"] not in work.access.projects:
            if why := request_kinds.unfit(work.view, params, actor.principal, work.now):
                raise AccessFileError(why)
        made.append(request_kinds.enrol_key(
            work, work.access.projects[params["project"]].id, params, receipt=None,
            origin="access add --reinstate" if reinstate else "access add", reinstate=reinstate))
    try:
        store.change(paths, mutate)
    except Exception as exc:
        entry.ended("failed", logged, str(exc))
        raise
    ids = dict(zip(("principal", "credential", "grant"), made[0]))
    entry.ended("succeeded", logged | ids)
    notice(paths, "project key added", f"{params['label']}: {params['preset']} on {params['project']} "
           f"({ids['credential']})." + (" It had been revoked before." if reinstate else ""))
    return ids | {"problem": write_ssh_keys(paths)}


def _target(work, id: str, *, supervisor: bool):
    """(edit function, id, options) that end what *id* names."""
    access = work.access
    if is_id(IdKind.CREDENTIAL, id) and (row := access.credentials.get(id)):
        if row.principal != access.owner and edit.credentials_of(access, row.principal) == (id,):
            return edit.revoke_principal, row.principal, {}     # its last key: its access ends with it
        return edit.revoke_credential, id, {"supervisor_allows_no_owner_key": supervisor}
    if is_id(IdKind.PRINCIPAL, id) and isinstance(access.principals.get(id), AgentPrincipal):
        return edit.revoke_principal, id, {}
    if is_id(IdKind.GRANT, id) and any(grant.id == id and isinstance(grant, PresetGrant) for grant in access.grants):
        return edit.revoke_grant, id, {}
    if entry := work.view.revocation(id):
        raise AccessFileError(f"{id} was already revoked at {entry.revoked_at}.")
    raise AccessFileError(f"{id} is not a key (cr_), a key holder (pr_) or a project grant (gr_) in the access file. "
                          "A plugin's access ends with: sudo boxmunge-server plugin access remove")


def revoke(paths, actor: Actor, id: object, reason: object) -> dict[str, Any]:
    """End a key, a key holder or one grant: the ids that ended, and a problem as `issue` gives it."""
    require_owner(actor, "revoke a key")
    if not isinstance(id, str) or not any(is_id(kind, id) for kind in
                                          (IdKind.CREDENTIAL, IdKind.PRINCIPAL, IdKind.GRANT)):
        raise AccessFileError("Name what to revoke by its id: cr_, pr_ or gr_. access whoami lists them for the owner.")
    reason = text(reason, "The reason")
    entry = Entry(paths, actor, REVOKE_ACTION, {})
    entry.accepted({"target": id, "reason": reason})
    ended: list[str] = []

    def mutate(work) -> None:
        still_valid(work.view, actor, work.now)
        function, target, options = _target(work, id, supervisor=actor.supervisor)
        before = len(work.tombstones)
        work.revoke(function, target, reason=reason, **options)
        ended.extend(row.id for row in work.tombstones[before:])
    try:
        store.change(paths, mutate)
    except Exception as exc:
        entry.ended("failed", {"target": id, "reason": reason}, str(exc))
        raise
    # The repair of a damaged tombstone file reads these ids back.
    entry.ended("succeeded", {"target": id, "reason": reason, "ids": ended})
    _void_requests(paths, set(ended))
    notice(paths, "access revoked", f"{', '.join(ended)}: {reason}")
    return {"ended": ended, "problem": write_ssh_keys(paths)}


def _void_requests(paths, ended: set[str]) -> None:
    """What a revoked key was still asking for."""
    with requests.ledger(paths) as held:
        for row in list(held.rows):
            if row.state == requests.PENDING and ended & {row.principal, row.credential}:
                held.end(row, requests.VOIDED, "the key that asked was revoked")


def recorded_import(paths, run: Callable[[Any], list[str]]) -> list[str]:
    """Run *run(paths)*, which takes over the owner's keys from the SSH key file, as the
    supervisor's change: in the audit log like the ones above, with one notice if a key was added."""
    before = store.load_view(paths)
    entry = Entry(paths, supervisor(before), IMPORT_ACTION, {})
    entry.accepted({})

    def added() -> list[str]:
        return sorted(store.load_view(paths).access.credentials.keys() - before.access.credentials.keys())
    try:
        lines = run(paths)
    except Exception as exc:
        entry.ended("failed", {"ids": added()}, str(exc))      # it can fail after the keys were enrolled
        raise
    ids = added()
    entry.ended("succeeded", {"ids": ids})
    if ids:
        notice(paths, "owner keys added", f"Taken from the SSH key file by the supervisor account: {', '.join(ids)}")
    return lines
