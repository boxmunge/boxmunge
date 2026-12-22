# SPDX-License-Identifier: Apache-2.0
"""Root-only identity verbs, reached through the root identity helper:
`reconcile`, `retire`, `prune`, `offbox-adopt`, `keys-rotate` and `brand-clear`.

They are the owner's explicit steps (brief §4.1). The helper refuses them
when the deploy user asks. `retire` is the only way a realm is tombstoned: it
asks for the realm name at the terminal and never accepts a --yes. So does
`offbox-adopt`, which makes the realm's off-box journal records this box's
own again after a rebuild or a rollback (offbox_adopt).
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
        projects = sorted(set(projects) | set(entry["members"]))
        entry["state"], entry["members"], entry["intent"] = "retired", {}, None
        realms.save_realm(paths, realm, entry)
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
    lines += stop_service(paths)
    return lines, notices


def stop_service(paths) -> list[str]:
    """The identity service stops with the last realm (identity.service.stop_after_last_retire)."""
    from boxmunge.identity.service import ServiceError, stop_after_last_retire
    try:
        return stop_after_last_retire(paths)
    except ServiceError as exc:
        raise HelperError(EXIT_REFUSED, f"Realm retired, but {exc}", "Run the command it names.") from exc


def run_prune(paths, idp: AdminClient, realm: str, actor: str) -> tuple[list[str], list[str]]:
    """Purge every disabled role of `realm` and its assignments (journaled by the IdP)."""
    with realm_lock(paths, realm, "prune"):
        result = idp.call("realm.prune", {"realm": realm})
        data = realms.load(paths)
        entry = (data or realms.empty())["realms"].get(realm)
        if entry is not None:
            entry["revision"] = result["revision"]
            realms.save_realm(paths, realm, entry)
    if not result["purged"]:
        return [f"Realm {realm} has no disabled roles; nothing was purged."], []
    purged = [f"Role {p['name']} purged from realm {realm} ({p['assignments_removed']} assignments removed)."
              for p in result["purged"]]
    return purged, purged


def run_offbox_adopt(paths, idp: AdminClient, realm: str, actor: str,
                     ask: Callable[[str], str]) -> tuple[list[str], list[str]]:
    """Adopt the realm's checked off-box records once the owner has typed its name; (lines, notices)."""
    from boxmunge.config import ConfigError
    from boxmunge.identity.backup_store import AgeCipher, BackupsBusy, Store
    from boxmunge.identity.offbox import OffboxError, from_config
    from boxmunge.identity.offbox_adopt import AdoptRefused, adopt
    from boxmunge.identity.offbox_seal import Sealer, SealRefused
    from boxmunge.identity.root_dir import RootDirError
    try:
        lines = adopt(Store(paths, AgeCipher(paths)), from_config(paths), Sealer(paths), realm, ask)
    except AdoptRefused as exc:
        raise HelperError(EXIT_REFUSED, exc.message, exc.fix) from exc
    except (SealRefused, OffboxError, BackupsBusy, RootDirError, ConfigError) as exc:
        raise HelperError(EXIT_REFUSED, f"{exc} Nothing was adopted.",
                          f"Fix what it names, then run: sudo boxmunge-server identity offbox-adopt {realm}") from exc
    return lines, [f"The off-box identity records of realm {realm} were adopted as this box's own by the owner."]


def run_keys_rotate(paths, idp: AdminClient, realm: str, actor: str, *,
                    retire_previous_now: bool = False) -> tuple[list[str], list[str]]:
    """A new signing key for `realm` at once (contract §6.15); (lines, notices)."""
    args = {"realm": realm, **({"retire_previous_now": True} if retire_previous_now else {})}
    with realm_lock(paths, realm, "keys-rotate"):
        idp.call("keys.rotate", args)
    if retire_previous_now:
        lines = [f"Realm {realm} now signs with a new key. The previous key was dropped at once: every token "
                 f"it signed stops validating as apps refetch the realm's keys, so people sign in again."]
        notice = f"The signing key of realm {realm} was replaced and the old key dropped at once, by the owner."
    else:
        lines = [f"Realm {realm} now signs with a new key. The previous key stays valid for 24 hours so "
                 f"tokens already issued keep working. If the old key may have leaked, run it again with "
                 f"--retire-previous-now."]
        notice = f"The signing key of realm {realm} was rotated by the owner."
    return lines, [notice]


def run_brand_clear(paths, idp: AdminClient, realm: str, actor: str) -> tuple[list[str], list[str]]:
    """Return `realm` to the built-in look (`spec.brand: {}`, contract §6.5); (lines, notices)."""
    with realm_lock(paths, realm, "brand-clear"):
        status = idp.call("realm.status", {"realm": realm})
        if status["state"] != "ready":
            raise HelperError(EXIT_REFUSED, f"Realm {realm} is {status['state']}, so its look can't be changed "
                              f"now. Nothing was changed.", "Follow boxmunge health's fix for the realm, then retry.")
        if not status["brand"]:
            return [f"Realm {realm} already has the built-in look; nothing was changed."], []
        result = idp.call("realm.apply", {"realm": realm, "expected_revision": status["revision"],
                                          "spec": {"auth_host": status["auth_host"], "display_name": realm,
                                                   "brand": {}}})
        data = realms.load(paths)
        entry = (data or realms.empty())["realms"].get(realm)
        if entry is not None:
            entry["revision"], entry["brand_digest"], entry["brand_assets"] = result["revision"], None, []
            realms.save_realm(paths, realm, entry)
    declaring = sorted(p for p, m in (entry or {"members": {}})["members"].items()
                       if m["deployed"] is not None and m["deployed"]["brand"] is not None)
    lines = [f"Realm {realm} has the built-in look again."]
    if declaring:
        lines.append(f"{', '.join(declaring)} still declare{'s' if len(declaring) == 1 else ''} identity.brand, "
                     f"so the brand returns at the next deploy. Remove brand from the manifest to keep it cleared.")
    return lines, [f"The look of realm {realm} was reset to the built-in look by the owner."]


ROOT = {"reconcile": run_reconcile, "retire": run_retire, "prune": run_prune, "offbox-adopt": run_offbox_adopt,
        "keys-rotate": run_keys_rotate, "brand-clear": run_brand_clear}
