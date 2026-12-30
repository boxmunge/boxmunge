# SPDX-License-Identifier: Apache-2.0
"""The root helper's data verbs: status, realms, members, invite, disable,
enable, reinvite and rotate.

Each returns one JSON-ready dict in the shape the identity actions validate.
None of them logs or audits what it returns: `member.list` is personal data
and an invite link is a bearer credential, so both go only to stdout. A
client secret never appears here at all: `rotate` writes it into the env file.
"""
from __future__ import annotations

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.helper_args import EXIT_MISSING, EXIT_REFUSED, HelperError, Request
from boxmunge.identity.manifest import parse
from boxmunge.identity.membership import client_label
from boxmunge.identity.provision import realm_lock

CLIENT_KEYS = ("label", "client_id", "has_secret", "secret_rotated_at", "previous_secret_valid_until")
_CONTRAST_PAIRS = (("text", "background"), ("text", "surface"), ("muted_text", "surface"),
                   ("accent_text", "accent"))
MIN_CONTRAST = 4.5


def _missing(message: str, fix: str) -> HelperError:
    return HelperError(EXIT_MISSING, message, fix)


def _data(paths) -> dict:
    return realms.load(paths) or realms.empty()


def _clients(status: dict) -> list[dict]:
    """The realm's clients; null (not an empty list) on a realm that isn't ready,
    which the contract allows: such a realm reports no client."""
    return status["clients"] if status["clients"] is not None else []


def _client(status: dict, label: str) -> dict | None:
    found = next((c for c in _clients(status) if c["label"] == label), None)
    return None if found is None else {k: found[k] for k in CLIENT_KEYS}


def _luminance(hex_color: str) -> float:
    def channel(v: int) -> float:
        c = v / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def low_contrast(brand: dict | None) -> list[str]:
    """The contract's contrast advice (§6.21), recomputed from the stored brand."""
    out = []
    for palette in ("colors", "colors_dark"):
        colors = (brand or {}).get(palette)
        if not colors:
            continue
        for fg, bg in _CONTRAST_PAIRS:
            a, b = sorted((_luminance(colors[fg]), _luminance(colors[bg])), reverse=True)
            ratio = (a + 0.05) / (b + 0.05)
            if ratio < MIN_CONTRAST:
                out.append(f"{palette}.{fg} on {palette}.{bg} is {ratio:.1f}:1, below {MIN_CONTRAST}:1; "
                           f"darken or lighten one of them.")
    return out


def describe_brand(brand: dict | None) -> str | None:
    if not brand:
        return None
    parts = []
    titles = [slots["tab_title"] for slots in (brand.get("text") or {}).values() if slots.get("tab_title")]
    if titles:
        parts.append(f"title {titles[0]!r}")
    parts += [name for name in ("logo", "favicon") if brand.get(name)]
    parts.append("light and dark colours" if brand.get("colors_dark") else
                 "light colours" if brand.get("colors") else "built-in colours")
    for key in ("font", "radius"):
        if brand.get(key):
            parts.append(f"{key} {brand[key]}")
    return ", ".join(parts)


def _membership(member: dict) -> str:
    if member["state"] == "adopted":
        return "adopted"
    return "active" if member["deployed"] is not None else "pending"


def status(paths, idp: AdminClient, req: Request) -> dict:
    project = req.project
    data = _data(paths)
    realm = realms.realm_of(data, project)
    if realm is not None:
        entry = data["realms"][realm]
        member = entry["members"][project]
        membership = _membership(member)
        block = member["deployed"] or member["pending"]
        open_intent = bool(entry["intent"] and entry["intent"]["project"] == project)
    else:
        from boxmunge.manifest import ManifestError, load_manifest
        try:
            spec, errors = parse(load_manifest(paths.project_manifest(project)))
        except ManifestError as exc:
            raise _missing(f"{exc}.", f"Deploy {project} first.") from exc
        if spec is None:
            raise _missing(f"{project}'s deployed manifest has no identity: block"
                           + (f" ({errors[0]})" if errors else "") + ".",
                           "Add identity: to the manifest and deploy, or name a project that has it.")
        realm, membership, block, open_intent = spec.realm, "none", {"roles": list(spec.roles)}, False
    st = idp.call("realm.status", {"realm": realm})
    prod, stage = _client(st, client_label(project, False)), _client(st, client_label(project, True))
    if block is not None:
        roles = list(block["roles"])
    else:
        roles = next((list(c["allowed_roles"]) for c in _clients(st) if c["label"] == project), [])
    return {"project": project, "realm": realm, "auth_host": st["auth_host"], "issuer": st["issuer"],
            "state": st["state"], "membership": membership, "revision": st["revision"], "roles": roles,
            "client": prod, "staging_client": stage, "brand": describe_brand(st["brand"]),
            "low_contrast": low_contrast(st["brand"]), "open_intent": open_intent}


def realms_list(paths, idp: AdminClient, req: Request) -> dict:
    rows = idp.call("realm.list", {})["realms"]
    data = _data(paths)
    return {"realms": [
        {"realm": r["realm"], "auth_host": r["auth_host"], "state": r["state"], "revision": r["revision"],
         "clients": r["clients"], "users_active": r["users_active"],
         "members": sorted(data["realms"].get(r["realm"], {"members": {}})["members"])}
        for r in rows]}


def members(paths, idp: AdminClient, req: Request) -> dict:
    try:
        return idp.call("member.list", {"realm": req.realm})
    except IdentityRefusal as exc:
        if exc.code != "cap_exceeded":
            raise
        raise HelperError(EXIT_REFUSED, f"The member list of realm {req.realm} is too large to show.",
                          "Open invites leave it as they expire. A change to one member still works with their "
                          "user id.") from exc


def invite(paths, idp: AdminClient, req: Request) -> dict:
    args = {"realm": req.realm, "roles": list(req.roles), "realm_admin": req.realm_admin}
    if req.ttl is not None:
        args["ttl_seconds"] = req.ttl
    if req.name_hint is not None:
        args["name_hint"] = req.name_hint
    result = idp.call("invite.create", args)
    return {"invite_id": result["invite_id"], "url": result["url"], "expires_at": result["expires_at"]}


def _member_call(idp: AdminClient, op: str, args: dict) -> dict:
    """A `member.*` op on one user; a user the realm doesn't have (`invalid_value` at
    /args/user_id: helper_args already checked the id's form) is said as missing."""
    try:
        return idp.call(op, args)
    except IdentityRefusal as exc:
        if (exc.code, exc.field) != ("invalid_value", "/args/user_id"):
            raise
        raise _missing(f"Realm {args['realm']} has no user {args['user_id']}.",
                       f"List the realm's users with: boxmunge identity members {args['realm']}") from exc


def member_change(paths, idp: AdminClient, req: Request) -> dict:
    result = _member_call(idp, f"member.{req.verb}", {"realm": req.realm, "user_id": req.user_id})
    return {k: result[k] for k in ("state", "sessions_ended", "families_revoked", "invites_voided")}


def reinvite(paths, idp: AdminClient, req: Request) -> dict:
    args = {"realm": req.realm, "user_id": req.user_id}
    if req.ttl is not None:
        args["ttl_seconds"] = req.ttl
    result = _member_call(idp, "member.reinvite", args)
    return {k: result[k] for k in ("invite_id", "url", "expires_at", "passkeys_removed", "sessions_ended",
                                   "families_revoked")}


def rotate(paths, idp: AdminClient, req: Request) -> dict:
    """client.rotate for the project's (or its staging) client; the new secret goes
    straight into the env file, written before this returns."""
    project, staging = req.project, req.staging
    data = _data(paths)
    realm = realms.realm_of(data, project)
    if realm is None:
        raise _missing(f"{project} is not a member of any realm.",
                       f"Deploy {project} with identity: first; check with boxmunge identity status {project}.")
    label = client_label(project, staging)
    with realm_lock(paths, realm, project):
        data = _data(paths)
        entry = data["realms"][realm]
        member = entry["members"][project]
        if entry["state"] == "retired":
            raise HelperError(EXIT_REFUSED, f"Realm {realm} was retired.",
                              f"Remove identity: from {project}'s manifest and deploy.")
        if member[("staging_client_id" if staging else "client_id")] is None:
            raise _missing(f"{project} has no {'staging ' if staging else ''}client in realm {realm}.",
                           f"Deploy{' and stage' if staging else ''} {project} with identity.oidc first.")
        block = member["deployed"]
        if block is None:
            raise HelperError(EXIT_REFUSED, f"{project}'s membership of realm {realm} is not committed "
                              f"({_membership(member)}), so its app origin is unknown.",
                              f"Deploy {project} and let the deploy finish, then rotate.")
        result = idp.call("client.rotate", {"realm": realm, "label": label,
                                            "revoke_previous": req.revoke_previous,
                                            "revoke_families": req.revoke_sessions})
        if result["label"] != label:
            raise HelperError(EXIT_REFUSED, f"The identity service rotated client {result['label']}, "
                              f"not {label}. Nothing was delivered.", "Report it.")
        env_files.write(paths, project, staging, env_files.OidcEnv(
            f"https://{entry['auth_host']}/r/{realm}", result["client_id"], result["client_secret"],
            env_files.app_origin(block["hosts"], staging)))
    return {"realm": realm, "label": label, "client_id": result["client_id"], "delivered": True,
            "previous_secret_valid_until": result["previous_secret_valid_until"],
            "families_revoked": result["families_revoked"]}


DATA = {"status": status, "realms": realms_list, "members": members, "invite": invite,
        "disable": member_change, "enable": member_change, "reinvite": reinvite, "rotate": rotate}
