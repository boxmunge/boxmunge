# SPDX-License-Identifier: Apache-2.0
"""Retiring a realm on this box, and finishing a retire that stopped part-way.

A retire is `realm.tombstone` in the identity service, then this box's side:
1. each member project's identity.env files are removed;
2. the realm's realms.json entry is marked retired, its members cleared;
3. the identity service stops when no realm is left (service.stop_after_last_retire).

Every step runs again safely, and the members are cleared only after their
files are gone, so a retire that stops anywhere still knows what is left.
The identity service's own clean-up after a tombstone (sessions, store, keys)
is its start-up recovery's to repeat. A realm the identity service has
tombstoned is finished here whether the owner runs `retire` or `reconcile`
again: realms.json is derived state, and the tombstone is the record.
"""
from __future__ import annotations

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal


def live_status(idp: AdminClient, realm: str) -> dict | None:
    """`realm.status` of `realm`, or None when the identity service has tombstoned it."""
    try:
        return idp.call("realm.status", {"realm": realm})
    except IdentityRefusal as exc:
        if exc.code == "realm_tombstoned":
            return None
        raise


def finish(paths, realm: str, entry: dict | None, also: list[str] | tuple = ()) -> tuple[list[str], list[str]]:
    """Steps 1 and 2 for a realm the identity service has tombstoned; the caller holds its
    realm lock. `entry` is its realms.json entry (None: no record), `also` more member
    projects. Returns (lines, every member project)."""
    projects = sorted(set(also) | set(entry["members"] if entry else ()))
    lines: list[str] = []
    for project in projects:
        if not paths.project_dir(project).is_dir():
            continue
        for staging in (False, True):
            if env_files.remove(paths, project, staging):
                lines.append(f"Removed {env_files.file_name(staging)} for {project}.")
    if entry is not None and (entry["state"], entry["members"], entry["intent"]) != ("retired", {}, None):
        realms.save_realm(paths, realm, {**entry, "state": "retired", "members": {}, "intent": None})
    return lines, projects


def unfinished(paths, realm: str) -> tuple[list[str], bool]:
    """Finish a retire the identity service already recorded; the caller holds the realm lock.
    Returns (lines, whether anything was left to finish)."""
    entry = (realms.load(paths) or realms.empty())["realms"].get(realm)
    lines, projects = finish(paths, realm, entry)
    done = entry is None or (entry["state"] == "retired" and not lines)
    if entry is None:
        lines.append(f"Realm {realm} is retired in the identity service and this box has no record of it; "
                     f"nothing was left to finish.")
    elif done:
        lines.append(f"Realm {realm} is retired, here and in the identity service.")
    else:
        lines.append(f"Realm {realm} was already retired in the identity service; the retire is now finished "
                     f"on this box.")
    return lines + member_lines(projects), not done


def member_lines(projects: list[str]) -> list[str]:
    return [f"  {project}: remove identity: from its manifest and deploy; until then its gated routes answer "
            f"503." for project in projects]
