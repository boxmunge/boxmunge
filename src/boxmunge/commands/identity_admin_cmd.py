# SPDX-License-Identifier: Apache-2.0
"""Root-only identity verbs, reached through the root identity helper:
`reconcile`, `retire` and `prune`.

They are the owner's explicit steps (brief §4.1). The helper refuses them
when the deploy user asks. `retire` is the only way a realm is tombstoned: it
asks for the realm name at the terminal and never accepts a --yes.
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity import env_files, realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.helper_args import EXIT_REFUSED, HelperError
from boxmunge.identity.provision import realm_lock
from boxmunge.identity.reconcile import reconcile


def run_reconcile(paths, idp: AdminClient, realm: str, actor: str) -> tuple[list[str], list[str]]:
    return reconcile(paths, idp, realm), []


def run_retire(paths, idp: AdminClient, realm: str, actor: str,
               ask: Callable[[str], str]) -> tuple[list[str], list[str]]:
    """Tombstone `realm` once the owner has typed its name; (lines, notices)."""
    status = idp.call("realm.status", {"realm": realm})
    data = realms.load(paths)
    entry = (data or realms.empty())["realms"].get(realm)
    projects = sorted(entry["members"]) if entry else []
    users = status["users"] or {}
    count = (users.get("active") or 0) + (users.get("disabled") or 0)
    members = ", ".join(projects) if projects else "none recorded"
    print(f"Retiring realm {realm} ends it for good: its {count} users, their passkeys and sessions end, "
          f"and the name {realm} can never be used again. Member projects: {members}. Their identity.env "
          f"files are removed, and their gated routes answer 503 until identity: is removed and they "
          f"are deployed.")
    typed = ask(f"Type the realm name ({realm}) to retire it: ")
    if typed.strip() != realm:
        raise HelperError(EXIT_REFUSED, f"The typed name {typed.strip()!r} is not {realm}. Nothing was changed.",
                          f"Run retire again and type {realm} exactly.")
    lines: list[str] = []
    with realm_lock(paths, realm, "retire"):
        result = idp.call("realm.tombstone", {"realm": realm, "confirm": realm})
        data = realms.load(paths) or realms.empty()
        entry = data["realms"].get(realm)
        if entry is None:
            entry = realms.new_entry(result["realm_id"], status["auth_host"], status["revision"] or 0)
            data["realms"][realm] = entry
        projects = sorted(set(projects) | set(entry["members"]))
        entry["state"], entry["members"], entry["intent"] = "retired", {}, None
        realms.save(paths, data)
        for project in projects:
            if not paths.project_dir(project).is_dir():
                continue
            for staging in (False, True):
                if env_files.remove(paths, project, staging):
                    lines.append(f"Removed {env_files.file_name(staging)} for {project}.")
    lines.append(f"Realm {realm} was retired at {result['tombstoned_at']}.")
    for project in projects:
        lines.append(f"  {project}: remove identity: from its manifest and deploy; until then its gated "
                     f"routes answer 503.")
    notices = [f"Realm {realm} was retired by the owner"
               + (f" (member projects: {', '.join(projects)})." if projects else ".")]
    return lines, notices


def run_prune(paths, idp: AdminClient, realm: str, actor: str) -> tuple[list[str], list[str]]:
    """Purge every disabled role of `realm` and its assignments (journaled by the IdP)."""
    with realm_lock(paths, realm, "prune"):
        result = idp.call("realm.prune", {"realm": realm})
        data = realms.load(paths)
        entry = (data or realms.empty())["realms"].get(realm)
        if entry is not None:
            entry["revision"] = result["revision"]
            realms.save(paths, data)
    if not result["purged"]:
        return [f"Realm {realm} has no disabled roles; nothing was purged."], []
    purged = [f"Role {p['name']} purged from realm {realm} ({p['assignments_removed']} assignments removed)."
              for p in result["purged"]]
    return purged, purged


ROOT = {"reconcile": run_reconcile, "retire": run_retire, "prune": run_prune}
