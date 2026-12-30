# SPDX-License-Identifier: Apache-2.0
"""Root-only identity verbs, reached through the root identity helper:
`reconcile`, `retire`, `prune`, `offbox-adopt`, `keys-rotate`, `brand-clear`,
`journal-quota` and `retry-start-up` (the one about every realm at once).

They are the owner's explicit steps (brief §4.1). The helper refuses them
when the deploy user asks. `retire` is the only way a realm is tombstoned: it
asks for the realm name at the terminal and never accepts a --yes. So does
`offbox-adopt`, which makes the realm's off-box journal records this box's
own again after a rebuild or a rollback (offbox_adopt).
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity import host_paths, realms, retire, retire_ship
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.helper_args import EXIT_REFUSED, EXIT_TRANSPORT, HelperError
from boxmunge.identity.provision import realm_lock
from boxmunge.identity.reconcile import reconcile


ROTATE_TRIES = 3


def serve_auth_hosts(paths, retry: str) -> None:
    """Caddy serves exactly the live realms' auth hosts again (identity_ensure.serve_auth_hosts,
    which tests replace): a retired realm's host goes, a rebuilt one comes back. Run under the
    realm lock, after realms.json is saved and before the service stops, so a reload Caddy
    rejects is the command's refusal."""
    from boxmunge.commands import identity_ensure
    identity_ensure.serve_auth_hosts(paths, retry=retry)


def run_reconcile(paths, idp: AdminClient, realm: str, actor: str) -> tuple[list[str], list[str]]:
    """Rebuild `realm`'s entry; a realm the identity service has tombstoned has its retire finished."""
    if retire.live_status(idp, realm) is None:
        return _finish_retire(paths, realm)
    again = f"run sudo boxmunge-server identity reconcile {realm} again"
    return reconcile(paths, idp, realm, after_save=lambda: serve_auth_hosts(paths, again)), []


def _finish_retire(paths, realm: str) -> tuple[list[str], list[str]]:
    """The identity service tombstoned `realm` but this box's side didn't finish: nothing
    irreversible is left, so no typed name is asked for."""
    with realm_lock(paths, realm, "retire"):
        lines, finished = retire.unfinished(paths, realm)
        serve_auth_hosts(paths, f"run sudo boxmunge-server identity retire {realm} again to finish it")
        lines += _forget_restore(paths, realm)
    notices = [f"The retire of realm {realm} was finished on this box by the owner."] if finished else []
    return lines + ship_retirement(paths) + stop_service(paths), notices


def _forget_restore(paths, realm: str) -> list[str]:
    """A retired realm is never restored: what an interrupted restore of it kept goes."""
    from boxmunge.identity.backup_store import AgeCipher, Store
    from boxmunge.identity.finalise_record import forget
    return forget(Store(paths, AgeCipher(paths)), realm)


def _tombstone_failed(idp: AdminClient, realm: str, exc: IdentityRefusal) -> HelperError | None:
    """realm.tombstone failed: whether the tombstone landed, and how to finish either way
    (None when the realm is still live: the refusal stands as it is)."""
    try:
        landed = retire.live_status(idp, realm) is None
    except IdentityRefusal:
        landed = None
    if landed is False:
        return None
    again = f"sudo boxmunge-server identity retire {realm}"
    what = ("The identity service retired the realm but did not finish its own clean-up"
            if landed else "It is not known whether the identity service retired the realm")
    return HelperError(EXIT_TRANSPORT, f"{what} ({exc.message}). Nothing on this box was changed yet.",
                       f"The identity service repeats its clean-up by itself, at its next tick and whenever it starts. "
                       f"Run {again} to finish the retire on this box. If the clean-up still fails, restart the "
                       f"service: sudo systemctl restart {host_paths.UNIT}")


def run_retire(paths, idp: AdminClient, realm: str, actor: str,
               ask: Callable[[str], str]) -> tuple[list[str], list[str]]:
    """Tombstone `realm` once the owner has typed its name; (lines, notices). A realm the
    identity service already tombstoned (a retire that stopped part-way) is finished."""
    status = retire.live_status(idp, realm)
    if status is None:
        return _finish_retire(paths, realm)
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
    with realm_lock(paths, realm, "retire"):
        try:
            result = idp.call("realm.tombstone", {"realm": realm, "confirm": realm})
        except IdentityRefusal as exc:
            failed = _tombstone_failed(idp, realm, exc)
            if failed is None:
                raise
            raise failed from exc
        entry = (realms.load(paths) or realms.empty())["realms"].get(realm)
        if entry is None:
            entry = realms.new_entry(result["realm_id"], status["auth_host"], status["revision"] or 0)
        lines, projects = retire.finish(paths, realm, entry, projects)
        serve_auth_hosts(paths, f"run sudo boxmunge-server identity retire {realm} again to finish it")
        lines += _forget_restore(paths, realm)
    if "instance_journal_head" in result:
        lines += retire_ship.keep_head(paths, result["instance_journal_head"], result["tombstoned_at"])
    lines.append(f"Realm {realm} was retired at {result['tombstoned_at']}.")
    lines += retire.member_lines(projects)
    notices = [f"Realm {realm} was retired by the owner"
               + (f" (member projects: {', '.join(projects)})." if projects else ".")]
    lines += ship_retirement(paths) + stop_service(paths)
    return lines, notices


def ship_retirement(paths) -> list[str]:
    """Copy the tombstone off the box at once (retire_ship.ship_now, which tests replace)."""
    return retire_ship.ship_now(paths)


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
    """Adopt the realm's checked off-box records, and accept an instance-journal loss, once the
    owner has typed its name; (lines, notices)."""
    from boxmunge.config import ConfigError
    from boxmunge.identity.backup_store import AgeCipher, BackupsBusy, Store
    from boxmunge.identity.offbox import OffboxError, from_config
    from boxmunge.identity.offbox_adopt import AdoptRefused, adopt
    from boxmunge.identity.offbox_seal import Sealer, SealRefused
    from boxmunge.identity.root_dir import RootDirError
    try:
        return adopt(Store(paths, AgeCipher(paths)), from_config(paths), Sealer(paths), realm, ask)
    except AdoptRefused as exc:
        raise HelperError(EXIT_REFUSED, exc.message, exc.fix) from exc
    except (SealRefused, OffboxError, BackupsBusy, RootDirError, ConfigError) as exc:
        raise HelperError(EXIT_REFUSED, f"{exc} Nothing was adopted.",
                          f"Fix what it names, then run: sudo boxmunge-server identity offbox-adopt {realm}") from exc


def _rotate(idp: AdminClient, args: dict) -> None:
    """keys.rotate writes the realm's waiting changes to its journal first and answers
    `conflict` when they are too many for one call: each call gets further (contract §9.5)."""
    for left in reversed(range(ROTATE_TRIES)):
        try:
            idp.call("keys.rotate", args)
            return
        except IdentityRefusal as exc:
            if exc.code != "conflict":
                raise
            if not left:
                raise HelperError(EXIT_REFUSED, f"The signing key of realm {args['realm']} was not changed after "
                                  f"{ROTATE_TRIES} tries: {exc.message}",
                                  "Wait a few minutes, then run the same command again.") from exc


def run_keys_rotate(paths, idp: AdminClient, realm: str, actor: str, *,
                    retire_previous_now: bool = False) -> tuple[list[str], list[str]]:
    """A new signing key for `realm` at once (contract §6.15); (lines, notices)."""
    args = {"realm": realm, **({"retire_previous_now": True} if retire_previous_now else {})}
    with realm_lock(paths, realm, "keys-rotate"):
        _rotate(idp, args)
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


def run_journal_quota(paths, idp: AdminClient, realm: str, actor: str, *,
                      journal_quota_mib: int) -> tuple[list[str], list[str]]:
    """Set how large `realm`'s journal may grow (`spec.limits`, contract §6.5); (lines, notices).

    `limits` is replaced whole when sent and kept when omitted, and boxmunge sets no other
    limit, so later deploys keep this quota. Code that ever sends another limit must send
    the quota with it, or the quota falls back to its default."""
    with realm_lock(paths, realm, "journal-quota"):
        status = idp.call("realm.status", {"realm": realm})
        if status["state"] != "ready":
            raise HelperError(EXIT_REFUSED, f"Realm {realm} is {status['state']}, so its journal quota can't be "
                              f"changed now. Nothing was changed.",
                              "Follow boxmunge health's fix for the realm, then retry.")
        result = idp.call("realm.apply", {"realm": realm, "expected_revision": status["revision"],
                                          "spec": {"auth_host": status["auth_host"],
                                                   "display_name": status["display_name"],
                                                   "limits": {"journal_quota_mib": journal_quota_mib}}})
        data = realms.load(paths)
        entry = (data or realms.empty())["realms"].get(realm)
        if entry is not None:
            entry["revision"] = result["revision"]
            realms.save_realm(paths, realm, entry)
    change = result["diff"]["realm"].get("limits")
    if change is None:
        return [f"Realm {realm}'s journal quota is already {journal_quota_mib} MiB; nothing was changed."], []
    before = change["from"].get("journal_quota_mib")
    was = "the default" if before is None else f"{before} MiB"
    return ([f"Realm {realm}'s journal may now grow to {journal_quota_mib} MiB (it was {was}). "
             f"Later deploys keep this."],
            [f"The journal quota of realm {realm} was set to {journal_quota_mib} MiB by the owner."])


def run_retry_start_up(paths, idp: AdminClient, realm: None, actor: str) -> tuple[list[str], list[str]]:
    """Try the realms set aside at start-up again, restarting admin alone; (lines, notices)."""
    from boxmunge.identity import service, set_aside
    try:
        lines = set_aside.retry(paths, idp, service.Docker())
    except service.ServiceError as exc:
        raise HelperError(EXIT_REFUSED, str(exc), "Do what it names, then see boxmunge health.") from exc
    if not lines:
        return ["No realm is set aside; nothing was restarted."], []
    return lines, ["The owner had the realms that were set aside at start-up tried again."]


ROOT = {"reconcile": run_reconcile, "retire": run_retire, "prune": run_prune, "offbox-adopt": run_offbox_adopt,
        "keys-rotate": run_keys_rotate, "brand-clear": run_brand_clear,
        "journal-quota": run_journal_quota, "retry-start-up": run_retry_start_up}
