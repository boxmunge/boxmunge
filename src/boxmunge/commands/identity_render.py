# SPDX-License-Identifier: Apache-2.0
"""How `boxmunge identity` prints what the identity actions return.

Owner text: plain sentences. Command hints go through cmd_hint, so the deploy
shell shows `identity members shop` and anyone else `boxmunge identity members shop`.
"""
from __future__ import annotations

from typing import Any

from boxmunge.cmd_hint import cmd_hint
from boxmunge.identity.idp_starting import STARTING_SIGN_IN
from boxmunge.redeploy_hint import redeploy_command

ROOT_FIX = "sudo boxmunge-server identity restore {realm} --pre-upgrade"


def state_note(realm: str, state: str) -> str | None:
    """What a realm that is not ready means for sign-in, and what to do; None when ready."""
    check = cmd_hint("identity realms")
    notes = {
        "awaiting_finalise": f"Sign-in for realm {realm} is paused: its data was restored and the restore is "
                             f"not finished, or its data doesn't match its journal. Finish or restore it with: "
                             f"sudo boxmunge-server identity restore {realm} <snapshot>, or see boxmunge health.",
        "store_too_new": f"Sign-in for realm {realm} is paused: its data is newer than this identity service "
                         f"understands. Upgrade boxmunge, or roll the realm back with: "
                         f"{ROOT_FIX.format(realm=realm)}",
        "store_not_migrated": f"Sign-in for realm {realm} is paused: its data upgrade failed at start-up "
                              f"(migration_failed). The identity service retries at every start. Check "
                              f"`{check}`; if it persists, roll the realm back with: "
                              f"{ROOT_FIX.format(realm=realm)}, or upgrade again.",
        "starting": f"Realm {realm} is starting: the identity service is finishing its start-up work or checking "
                    f"the realm's data, normally in seconds. {STARTING_SIGN_IN} Nothing to do; if `{check}` still says so after 10 minutes, boxmunge health says why.",
        "start_up_failed": f"Sign-in for realm {realm} is paused: the identity service stopped twice while it was "
                           f"starting this realm, so it set the realm aside. Its data is kept. Try it again with: "
                           f"sudo boxmunge-server identity retry-start-up. If it is set aside again, restore it with: "
                           f"sudo boxmunge-server identity restore {realm} <snapshot>.",
        "journal_too_new": f"Sign-in for realm {realm} is paused: its journal is newer than this identity "
                           f"service understands. Upgrade boxmunge; see boxmunge health.",
    }
    return None if state == "ready" else notes.get(state, f"Realm {realm} is {state}; see boxmunge health.")


def _count(value: int | None) -> str:
    return "-" if value is None else str(value)


def realms(data: dict[str, Any]) -> list[str]:
    rows = data["realms"]
    if not rows:
        return ["No realms on this box. A realm appears when a project with an identity: block is deployed."]
    table = [("REALM", "STATE", "AUTH HOST", "USERS", "PROJECTS")] + [
        (r["realm"], r["state"], r["auth_host"], _count(r["users_active"]), ", ".join(r["members"]) or "-")
        for r in rows]
    widths = [max(len(row[i]) for row in table) for i in range(5)]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in table]
    return lines + [note for r in rows if (note := state_note(r["realm"], r["state"]))]


def _client(label: str, client: dict[str, Any] | None) -> str:
    if client is None:
        return f"  {label}: none"
    secret = ("secret set" + (f", rotated {client['secret_rotated_at']}" if client["secret_rotated_at"] else "")
              if client["has_secret"] else "no secret")
    old = (f"; the previous secret works until {client['previous_secret_valid_until']}"
           if client["previous_secret_valid_until"] else "")
    return f"  {label}: {client['client_id']} ({secret}{old})"


def status(data: dict[str, Any]) -> list[str]:
    lines = [f"Project {data['project']}: realm {data['realm']} ({data['issuer']})",
             f"  Membership: {data['membership']}",
             f"  Realm state: {data['state']}" + (f" (revision {data['revision']})" if data["revision"] else ""),
             f"  Roles: {', '.join(data['roles']) or 'none'}",
             _client("Client", data["client"]), _client("Staging client", data["staging_client"]),
             f"  Brand: {data['brand'] or 'the built-in look'}"]
    lines += [f"  Contrast advice: {advice}" for advice in data["low_contrast"]]
    if data["open_intent"]:
        lines.append(f"  A deploy of {data['project']} is part-way through a change to this realm: "
                     f"finish it by deploying {data['project']} again.")
    note = state_note(data["realm"], data["state"])
    return lines + ([note] if note else [])


def members(data: dict[str, Any], realm: str) -> list[str]:
    lines = [f"Realm {realm}: {len(data['members'])} users"]
    for m in data["members"]:
        flags = ", ".join(m["roles"] + (["realm admin"] if m["realm_admin"] else [])) or "no roles"
        lines.append(f"  {m['user_id']}  {m['display_name']}  {m['state']}  {flags}  "
                     f"{m['passkeys']} passkeys  last sign-in {m['last_sign_in_at'] or 'never'}")
    for p in data["pending_invites"]:
        who = f" for {p['for_user_id']}" if p["for_user_id"] else ""
        lines.append(f"  Pending invite {p['invite_id']}{who}: "
                     f"{', '.join(p['roles']) or 'no roles'}"
                     f"{', realm admin' if p['realm_admin'] else ''}; expires {p['expires_at']}")
    return lines


def invite(data: dict[str, Any]) -> list[str]:
    who = f"for {data['user_id']} in realm {data['realm']}" if "user_id" in data else f"for realm {data['realm']}"
    roles = ", ".join(data["roles"]) if "roles" in data else None
    lines = [f"Invite link {who}. It is a one-time enrolment credential: it is shown once and not stored.",
             f"  {data['url']}", f"  Expires: {data['expires_at']}"]
    if roles is not None:
        lines.append(f"  Roles: {roles or 'none'}" + ("; realm admin" if data["realm_admin"] else ""))
    if "passkeys_removed" in data:
        lines.append(f"  Removed {data['passkeys_removed']} passkeys and ended {data['sessions_ended']} "
                     f"sessions; their sign-ins are revoked until the link is used.")
    return lines


def member_changed(data: dict[str, Any], verb: str) -> list[str]:
    if verb == "disable":
        return [f"User {data['user_id']} is disabled in realm {data['realm']}: {data['sessions_ended']} sessions "
                f"and {data['families_revoked']} sign-in families ended, {data['invites_voided']} invites voided."]
    return [f"User {data['user_id']} is enabled in realm {data['realm']}. They sign in again with their passkey."]


def rotated(data: dict[str, Any], paths) -> list[str]:
    project = data["project"]
    if not data["delivered"]:
        return [f"Rotated the secret of {data['client_id']}, but it was not written to the project's env file. "
                f"Run it again."]
    lines = [f"Rotated the client secret of {data['label']} ({data['client_id']}) into its identity env file. "
             f"The secret is not shown. {project}'s containers read it when they start: run "
             f"`{cmd_hint(redeploy_command(paths, project))}`."]
    if data["previous_secret_valid_until"]:
        lines.append(f"The previous secret works until {data['previous_secret_valid_until']}.")
    else:
        lines.append("The previous secret no longer works.")
    if data["families_revoked"]:
        lines.append(f"{data['families_revoked']} sign-in families were ended: people sign in again.")
    return lines
