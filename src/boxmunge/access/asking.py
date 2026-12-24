# SPDX-License-Identifier: Apache-2.0
"""What any key may do: ask for a change, see what became of it, and see who it is.

`ask` needs root, because it writes the request store. The two views read only.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from boxmunge.access import request_kinds, requests, store
from boxmunge.access.approving import APPROVE_COMMAND
from boxmunge.access.authority import Actor, still_valid
from boxmunge.access.granting import Entry, notice
from boxmunge.access.requests import Request, RequestError
from boxmunge.access.schema import PresetGrant
from boxmunge.access.view import AccessView

REQUEST_ACTION = "access.request"
WAITING = "access request waiting"


def next_step(row: Request) -> str:
    """What has to happen now, for whoever asked."""
    if row.state == requests.PENDING:
        return (f"Waiting for the owner until {row.expires_at}. The owner approves it in the dashboard under "
                f"Approvals, or runs: {APPROVE_COMMAND} {row.id}")
    if row.state == requests.APPROVED:
        return "Approved. The change is being made."
    return f"{row.state}: {row.reason}"


def shown(row: Request) -> dict[str, Any]:
    return {"id": row.id, "state": row.state, "kind": row.kind, "asked_at": row.created_at,
            "expires_at": row.expires_at, "change": dict(row.params), "next": next_step(row)}


def ask(paths, actor: Actor, change: object, values: object) -> dict[str, Any]:
    """Record a request, or return the waiting one that already asks for the same."""
    if actor.credential is None:
        raise RequestError("The supervisor needs no request. Use access add, or plugin access.")
    now = store.now()
    kind, params = request_kinds.check(change, values, now)
    with requests.ledger(paths) as held:
        view = store.load_view(paths)
        still_valid(view, actor, held.now)
        # A reason would tell a project key about projects it does not hold. Then
        # the request is taken as it is, and the owner sees the reason.
        may_know = actor.owner or params["project"] in _projects(view, actor.principal, held.now)
        if may_know and (why := request_kinds.unfit(view, params, actor.principal, held.now)):
            raise RequestError(why)
        # Which plugins are on the box is the owner's to know, whatever project the key holds.
        if actor.owner and (why := request_kinds.not_installed(params, request_kinds.installed(paths, params))):
            raise RequestError(why)
        known = {row.id for row in held.rows}
        row = held.add(kind, params, actor.principal, actor.credential, bounded=not actor.owner)
        if new := row.id not in known:
            Entry(paths, actor, REQUEST_ACTION, {}).ended("succeeded", {"request": row.asked()})
        label, count = view.access.principals[actor.principal].label, len(held.waiting(actor.principal))
    if new and row.told_at:                    # a channel can take seconds, so not under the lock
        notice(paths, WAITING, _told(row, label, count))
    return shown(row)


def _told(row: Request, label: str, count: int) -> str:
    """For the owner's phone: who asks and what to do, and nothing the request says."""
    more = f" {count} requests of this key holder are waiting." if count > 1 else ""
    return (f"{row.id} from {request_kinds.Quoted.of(label)}.{more} To see it and approve or deny it, open "
            f"Approvals in the dashboard, or run: {APPROVE_COMMAND} {row.id}")


def seen(paths, actor: Actor) -> list[dict[str, Any]]:
    """The caller's own requests, newest first. The owner sees everyone's."""
    return [shown(row) for row in requests.listing(
        paths, store.now(), principal=None if actor.owner else actor.principal)]


def _projects(view: AccessView, principal: str, now: datetime) -> dict[str, PresetGrant]:
    return {name: grant for grant in view.grants_for(principal, now) if isinstance(grant, PresetGrant)
            if (name := view.project_name(grant.project))}


def _grants(view: AccessView, principal: str, now: datetime) -> list[dict[str, Any]]:
    return [{"project": name, "preset": grant.preset, "expires_at": grant.expires_at, "id": grant.id}
            for name, grant in sorted(_projects(view, principal, now).items())]


def _key(view: AccessView, id: str, now: datetime) -> dict[str, Any]:
    row = view.access.credentials[id]
    return {"id": id, "label": row.label, "fingerprint": row.fingerprint, "expires_at": row.expires_at,
            "usable": view.credential_refusal(id, now) is None}


def whoami(view: AccessView, actor: Actor, now: datetime) -> dict[str, Any]:
    """The caller, its key, what it may do, and what a newer boxmunge wrote about it. For the owner, about everyone."""
    access = view.access

    def holder(principal: str) -> dict[str, Any]:
        owner = principal == access.owner
        return {"principal": principal, "label": access.principals[principal].label,
                "type": "owner" if owner else "project_key",
                "projects": [] if owner else _grants(view, principal, now),
                "keys": [_key(view, id, now) for id, row in access.credentials.items() if row.principal == principal]}
    me = holder(actor.principal)
    if not actor.owner:
        me["keys"] = [key for key in me["keys"] if key["id"] == actor.credential]
    holders = [holder(id) for id in dict.fromkeys(row.principal for row in access.credentials.values())
               ] if actor.owner else []
    mine = {actor.principal, actor.credential, *(grant["id"] for grant in me["projects"])}
    notices = [note for note in access.notices if actor.owner or any(id and id in note for id in mine)]
    return {**me, "key": actor.credential, "route": actor.via, "holders": holders, "notices": notices}
