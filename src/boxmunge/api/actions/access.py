# SPDX-License-Identifier: Apache-2.0
"""Access actions: who am I, ask for access, see my requests, and the supervisor's approval.

The first three are for a session with a key: its credential is the caller, so a
session without one is refused. A request goes to root like the command's does.
No parameter is called `project`, because a request may name a project that its
key does not hold.
"""
from __future__ import annotations

from typing import Any

from boxmunge import access_client
from boxmunge.access import approving, asking, store
from boxmunge.access.authority import Actor, by_credential
from boxmunge.access.presets import SCOPE_BOX, SCOPE_FILTERED
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import BOOLEAN, NULLABLE_STRING, STRING, arr, obj

_KINDS = frozenset({PrincipalKind.OPERATOR, PrincipalKind.PROJECT_AGENT})

_GRANT = obj({"project": STRING, "preset": STRING, "expires_at": NULLABLE_STRING, "id": STRING})
_KEY = obj({"id": STRING, "label": STRING, "fingerprint": STRING, "expires_at": NULLABLE_STRING, "usable": BOOLEAN})
_HOLDER = {"principal": STRING, "label": STRING, "type": {"type": "string", "enum": ["owner", "project_key"]},
           "projects": arr(_GRANT), "keys": arr(_KEY)}
_TEXT = {"type": "string", "minLength": 1, "maxLength": 1024}
# What one kind of request needs besides these is checked by access.request_kinds.
_VALUES = {
    "project": {**_TEXT, "description": "The project the request is for."},
    "preset": {"type": "string", "enum": ["observe", "maintain"], "description": "For change key or project."},
    "expires_at": {**_TEXT, "description": "Optional end of the access, as 2026-12-31T23:59:59Z."},
    "label": {**_TEXT, "description": "For change key: a name for its holder."},
    "public_key": {**_TEXT, "description": "For change key: the line in the .pub file. Never a private key."},
    "plugin": {**_TEXT, "description": "For change plugin."},
    "level": {"type": "string", "enum": ["observe", "operate", "manage", "none"], "description": "For change plugin."},
}
_REQUEST = obj({
    "id": STRING, "state": STRING, "kind": STRING, "asked_at": STRING, "expires_at": STRING, "next": STRING,
    "change": obj({"change": STRING, "project": STRING, "preset": STRING, "expires_at": NULLABLE_STRING,
                   "label": STRING, "public_key": STRING, "plugin": STRING, "level": STRING},
                  optional=("preset", "expires_at", "label", "public_key", "plugin", "level"))})


def _caller(ctx: ActionContext) -> Actor:
    who = ctx.principal
    if who.credential is None:
        raise ActionError(ErrorCode.UNAVAILABLE, "This session has no key of its own to ask with. Sign in over SSH "
                          "or MCP with a key that is enrolled on this box.")
    try:
        return by_credential(store.load_view(ctx.paths), who.credential, store.now(), via=who.via)
    except (OSError, ValueError) as exc:
        raise ActionError(ErrorCode.FORBIDDEN, str(exc)) from exc


def _whoami(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return asking.whoami(store.load_view(ctx.paths), _caller(ctx), store.now())


def _requests(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return {"requests": asking.seen(ctx.paths, _caller(ctx))}


def _request(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    values = dict(params["values"])
    if params["change"] != "plugin":
        values.setdefault("expires_at", None)
    try:
        return access_client.request(ctx.paths, _caller(ctx), params["change"], values)
    except access_client.AccessCallError as exc:
        raise ActionError(ErrorCode.FAILED, str(exc)) from exc


def _approve(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    try:
        done, problem = approving.approve(ctx.paths, params["id"], approving.Approver("supervisor"),
                                          hash=params["hash"], revision=params["revision"])
    except (OSError, ValueError) as exc:
        raise ActionError(ErrorCode.FAILED, str(exc)) from exc
    return {"id": done.id, "state": done.state, "problem": problem}


ACTIONS = (
    Action("access.whoami", Tier.OBSERVE, SCOPE_FILTERED,
           "Show the key this session uses, the projects it may work on and until when.",
           obj({}), obj({**_HOLDER, "key": NULLABLE_STRING, "route": STRING, "holders": arr(obj(_HOLDER)),
                              "notices": arr(STRING)}),
           _whoami, cli="access", mcp=True, kinds=_KINDS),
    Action("access.requests", Tier.OBSERVE, SCOPE_FILTERED,
           "List the requests for access this key's holder made, and what became of them.",
           obj({}), obj({"requests": arr(_REQUEST)}), _requests, cli="access", mcp=True, kinds=_KINDS),
    Action("access.request", Tier.OPERATE, SCOPE_FILTERED,
           "Ask the owner for a new project key, for access to a project, or for a plugin's level on one. "
           "It changes nothing until the owner approves it.",
           obj({"change": {"type": "string", "enum": ["key", "project", "plugin"]},
                "values": obj(_VALUES, optional=tuple(name for name in _VALUES if name != "project"))}),
           _REQUEST, _request, cli="access", mcp=True, kinds=_KINDS),
    Action("access.approve", Tier.GOVERN, SCOPE_BOX,
           "Approve one request for access, as it was shown. The supervisor account's step.",
           obj({"id": STRING, "hash": STRING, "revision": STRING}),
           obj({"id": STRING, "state": STRING, "problem": NULLABLE_STRING}), _approve,
           cli="access", supervisor_only=True, kinds=frozenset({PrincipalKind.OPERATOR})),
)
