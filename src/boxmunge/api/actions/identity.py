# SPDX-License-Identifier: Apache-2.0
"""Application identity actions: the realms projects share and their members.

Every handler is a thin call to the root identity helper over SSH (the
deploy user's sudo rule): the helper alone reaches the identity service's
admin socket, so apid never needs it. Reached through apid or any other
route that is not an SSH session or the MCP stdio server, a handler
refuses with `unavailable`.

All are govern actions open to operators only (D-L): none is plugin-grantable,
none is queued. Only `identity.realms` and `identity.status` are open to
agents (MCP). `identity.invite` returns a bearer enrolment link and
`identity.members` returns personal data, so neither is ever open to an
agent. `retire`, `reconcile`, `prune` and `restore` are root commands, not
actions.

Scope: an action on one project's identity takes the project lock; an action
on a realm affects every project that shares it, so its scope is the box. The
realm lock is taken by the helper, which owns the realm state; the action
layer holds no realm lock.

The helper's answer is projected field by field. A secret never passes: if
the helper returns one, the action fails instead of dropping it silently.
"""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_BOX, SCOPE_PROJECT
from boxmunge.api.actions._common import deployed_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import PrincipalKind, Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.schema import BOOLEAN, INTEGER, NULLABLE_STRING, STRING, arr, nullable, obj
from boxmunge.cmd_hint import cmd_hint

REALM_PATTERN = "[a-z0-9][a-z0-9-]{0,62}"
ROLE_PATTERN = "[a-z][a-z0-9_-]{0,31}"
USER_PATTERN = "[0-7][0-9a-hjkmnp-tv-z]{25}"
TTL_MIN, TTL_MAX = 600, 1_209_600
_SSH_KINDS = frozenset({PrincipalKind.OPERATOR, PrincipalKind.AGENT})
# A project agent's presets, not these kinds, open an action to it.
_CALLER_KINDS = _SSH_KINDS | {PrincipalKind.PROJECT_AGENT}

PROJECT: dict[str, Any] = {
    "type": "string", "pattern": "[a-z0-9][a-z0-9-]{0,62}",
    "description": "A deployed project that declares identity."}
REALM: dict[str, Any] = {"type": "string", "pattern": REALM_PATTERN,
                         "description": "A realm, as identity.realms names it."}
USER: dict[str, Any] = {"type": "string", "pattern": USER_PATTERN,
                        "description": "A realm user's id, as identity.members lists it."}
TTL: dict[str, Any] = {"type": "integer", "minimum": TTL_MIN, "maximum": TTL_MAX,
                       "description": "Link lifetime in seconds (600 to 1,209,600)."}
COUNT = INTEGER
# The contract gives these null until the realm is ready.
NULLABLE_COUNT = nullable(INTEGER)
TIME = STRING

# IdentityHelperError.kind -> the action refusal code.
_REFUSAL_CODES = {"refused": ErrorCode.INVALID_PARAMS, "missing": ErrorCode.NOT_FOUND,
                  "transport": ErrorCode.FAILED}
SECRET_KEYS = frozenset({"client_secret", "secret", "token", "invite_token"})


def helper_call(paths: Any, verb: str, args: dict[str, Any]) -> dict[str, Any]:
    """The helper's answer for *verb* (the deploy-side identity client)."""
    try:
        from boxmunge import identity_client
    except ModuleNotFoundError as e:
        if e.name != "boxmunge.identity_client":
            raise
        raise ActionError(ErrorCode.FAILED,
                          "identity support is not installed in this release") from e
    try:
        return identity_client.call(paths, verb, args)
    except identity_client.IdentityHelperError as e:
        code = _REFUSAL_CODES.get(getattr(e, "kind", None))
        if code is None:
            raise ActionError(ErrorCode.FAILED, f"{e} (unclassified helper error)") from e
        raise ActionError(code, str(e)) from e


def _call(ctx: ActionContext, verb: str, args: dict[str, Any]) -> dict[str, Any]:
    if ctx.principal.kind not in _CALLER_KINDS:
        raise ActionError(ErrorCode.UNAVAILABLE, f"Identity commands run over SSH: {cmd_hint('identity ...')}")
    return helper_call(ctx.paths, verb, args)


def _secret_keys(value: Any) -> set[str]:
    """Every secret-named key at any depth of dicts and lists."""
    if isinstance(value, dict):
        found = SECRET_KEYS & set(value)
        return found.union(*(_secret_keys(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(_secret_keys(v) for v in value))
    return set()


def _pick(data: dict[str, Any], schema: dict[str, Any], what: str) -> dict[str, Any]:
    """The fields *schema* names, from the helper's answer. A missing field is
    left for the result check to refuse; an extra one is dropped, except a
    secret, which fails the call."""
    leaked = sorted(_secret_keys(data))
    if leaked:
        raise ActionError(ErrorCode.FAILED,
                          f"The identity helper returned {leaked[0]} for {what}, which "
                          f"this action never carries. Nothing was shown. This is a boxmunge "
                          f"bug; please report it.")
    return {key: data[key] for key in schema["properties"] if key in data}


def _read(verb: str, schema: dict[str, Any], key: str | None = None):
    def handler(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
        if "project" in params:
            deployed_project(ctx.paths, params["project"])
        data = _call(ctx, verb, dict(params))
        if key is None:
            return _pick(data, schema, verb)
        return {key: [_pick(row, schema["properties"][key]["items"], verb)
                      for row in data[key]]}
    return handler


CLIENT = obj({"label": STRING, "client_id": STRING, "has_secret": BOOLEAN,
              "secret_rotated_at": NULLABLE_STRING,
              "previous_secret_valid_until": NULLABLE_STRING})
STATUS = obj({
    "project": STRING, "realm": STRING, "auth_host": STRING, "issuer": STRING,
    "state": STRING, "membership": STRING, "revision": NULLABLE_COUNT,
    "roles": arr(STRING),
    "client": nullable(CLIENT), "staging_client": nullable(CLIENT),
    "brand": NULLABLE_STRING, "low_contrast": arr(STRING),
    "open_intent": BOOLEAN,
})
REALM_ROW = obj({"realm": STRING, "auth_host": STRING, "state": STRING, "revision": NULLABLE_COUNT,
                 "clients": NULLABLE_COUNT, "users_active": NULLABLE_COUNT, "members": arr(STRING)})
REALMS = obj({"realms": arr(REALM_ROW)})
MEMBER = obj({"user_id": STRING, "display_name": STRING, "state": STRING, "roles": arr(STRING),
              "realm_admin": BOOLEAN, "passkeys": COUNT, "last_sign_in_at": NULLABLE_STRING,
              "created_at": STRING})
PENDING = obj({"invite_id": STRING, "roles": arr(STRING), "realm_admin": BOOLEAN,
               "expires_at": STRING, "for_user_id": NULLABLE_STRING})
MEMBERS = obj({"members": arr(MEMBER), "pending_invites": arr(PENDING)})
LINK = {"type": "string", "pattern": r"https://[^#]+/r/[^#]+/invite#nbmiv_[A-Za-z0-9_-]{43}",
        "secret": True,
        "description": "The enrolment link, with its # fragment. Shown once, never stored."}
INVITED = obj({"realm": STRING, "invite_id": STRING, "url": LINK, "expires_at": TIME,
               "roles": arr(STRING), "realm_admin": BOOLEAN})
REINVITED = obj({"realm": STRING, "user_id": STRING, "invite_id": STRING, "url": LINK,
                 "expires_at": TIME, "passkeys_removed": COUNT, "sessions_ended": COUNT,
                 "families_revoked": COUNT})
MEMBER_CHANGED = obj({"realm": STRING, "user_id": STRING, "state": STRING,
                      "sessions_ended": COUNT, "families_revoked": COUNT,
                      "invites_voided": COUNT})
ROTATED = obj({"project": STRING, "realm": STRING, "label": STRING, "client_id": STRING,
               "delivered": BOOLEAN, "previous_secret_valid_until": NULLABLE_STRING,
               "families_revoked": COUNT})


def _with_realm(verb: str, schema: dict[str, Any]):
    base = _read(verb, schema)

    def handler(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
        result = base(params, ctx)
        echoed = {key: params[key] for key in ("realm", "user_id")
                  if key in schema["properties"] and key in params}
        return {**echoed, **result}
    return handler


def _invite(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    args = {"roles": [], "realm_admin": False, **params}
    data = _call(ctx, "invite", args)
    url = data.get("url")
    out = _pick({k: v for k, v in data.items() if k != "url"}, INVITED, "invite")
    return {"realm": params["realm"], "roles": args["roles"], "realm_admin": args["realm_admin"],
            **out, "url": url}


def _rotate(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    deployed_project(ctx.paths, params["project"])
    args = {"staging": False, "revoke_previous": False, "revoke_sessions": False, **params}
    data = _call(ctx, "rotate", args)
    return {"project": params["project"], **_pick(data, ROTATED, "rotate")}


def _action(name: str, summary: str, params: dict[str, Any], result: dict[str, Any], handler,
            *, scope: str, optional: tuple[str, ...] = (), agent: bool = False) -> Action:
    return Action(
        name=name, tier=Tier.GOVERN, scope=scope, summary=summary,
        params=obj(params, optional=optional), result=result, handler=handler,
        locks=("project",) if scope == SCOPE_PROJECT else (), cli="identity",
        mcp=agent, agent_allowed=agent, risk=Risk.HIGH,
        kinds=_SSH_KINDS if agent else frozenset({PrincipalKind.OPERATOR}))


ACTIONS = (
    _action("identity.realms", "List the realms on this box, with their member projects.",
            {}, REALMS, _read("realms", REALMS, "realms"), scope=SCOPE_BOX, agent=True),
    _action("identity.status", "Show a project's realm, client, roles and brand.",
            {"project": PROJECT}, STATUS, _read("status", STATUS),
            scope=SCOPE_PROJECT, agent=True),
    _action("identity.rotate_secret",
            "Rotate a project's OIDC client secret into its identity.env (staging: the "
            "<project>-staging client, into identity-staging.env). The secret is never returned. The previous secret stays valid for an hour unless "
            "revoke_previous is set.",
            {"project": PROJECT, "staging": BOOLEAN, "revoke_previous": BOOLEAN,
             "revoke_sessions": BOOLEAN},
            ROTATED, _rotate, scope=SCOPE_PROJECT,
            optional=("staging", "revoke_previous", "revoke_sessions")),
    _action("identity.invite",
            "Create an invite link for a realm. The link is a bearer enrolment link, "
            "returned once.",
            {"realm": REALM, "roles": arr({"type": "string", "pattern": ROLE_PATTERN}),
             "realm_admin": BOOLEAN, "ttl_seconds": TTL,
             "name_hint": {"type": "string", "minLength": 1, "maxLength": 64, "secret": True,
                           "description": "Pre-fills the invitee's name; personal data, never audited."}},
            INVITED, _invite, scope=SCOPE_BOX, optional=("roles", "realm_admin", "ttl_seconds", "name_hint")),
    _action("identity.members",
            "List a realm's users and pending invites. Personal data: terminal only.",
            {"realm": REALM}, MEMBERS, _with_realm("members", MEMBERS), scope=SCOPE_BOX),
    _action("identity.disable", "Disable a realm user: ends their sessions and refresh families.",
            {"realm": REALM, "user_id": USER}, MEMBER_CHANGED,
            _with_realm("disable", MEMBER_CHANGED), scope=SCOPE_BOX),
    _action("identity.enable", "Enable a disabled realm user.",
            {"realm": REALM, "user_id": USER}, MEMBER_CHANGED,
            _with_realm("enable", MEMBER_CHANGED), scope=SCOPE_BOX),
    _action("identity.reinvite",
            "Reissue a realm user's enrolment: removes their passkeys, ends their sessions "
            "and returns a new invite link, once.",
            {"realm": REALM, "user_id": USER, "ttl_seconds": TTL}, REINVITED,
            _with_realm("reinvite", REINVITED), scope=SCOPE_BOX, optional=("ttl_seconds",)),
)
