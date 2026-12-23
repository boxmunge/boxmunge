# SPDX-License-Identifier: Apache-2.0
"""`identity reconcile <realm>`: rebuild one realm's realms.json entry.

realms.json is derived state (brief §4.1). Reconcile rebuilds a realm's entry
from the identity service's own record (`realm.status`: client labels are
project names, `<p>-staging` is p's staging client) plus each project's
deployed manifest. A labelled client whose project isn't deployed with this
realm is kept as `adopted`, never dropped: its roles keep counting through
its IdP client record. Reconcile changes nothing in the identity service, and
leaves every other realm's entry as it was. A realm the identity service has
tombstoned is not rebuilt: the reconcile verb finishes its retire instead
(identity.retire), since the tombstone is the identity service's record.
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.identity import realms
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.membership import block_for, project_of_label, realm_brand
from boxmunge.identity.provision import realm_lock


class ReconcileRefused(Exception):
    """Reconcile can't rebuild the entry: (message, fix)."""

    def __init__(self, message: str, fix: str):
        self.message, self.fix = message, fix
        super().__init__(f"{message} Fix: {fix}")


def deployed_block(paths, project: str, realm: str) -> dict | None:
    """The project's identity block from its deployed manifest, when that names `realm`."""
    from boxmunge.identity.manifest import parse
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.project_registry import is_registered
    if not is_registered(project, paths):
        return None
    try:
        manifest = load_manifest(paths.project_manifest(project))
    except ManifestError as exc:
        raise ReconcileRefused(f"{project}'s deployed manifest can't be read ({exc}).",
                               f"Repair or redeploy {project}, then reconcile again.") from exc
    spec, errors = parse(manifest)
    if errors:
        raise ReconcileRefused(f"{project}'s deployed manifest: {errors[0]}",
                               f"Fix and redeploy {project}, then reconcile again.")
    if spec is None or spec.realm != realm:
        return None
    from boxmunge.identity.membership import BrandImageError
    try:
        return block_for(manifest, spec, paths.project_dir(project))
    except BrandImageError as exc:
        raise ReconcileRefused(str(exc), f"Redeploy {project}, then reconcile again.") from exc


def rebuild_entry(status: dict, block_of: Callable[[str], dict | None]) -> dict:
    """The realm's entry from `realm.status` and each member's deployed block."""
    entry = realms.new_entry(status["realm_id"], status["auth_host"], status["revision"])
    for client in status["clients"]:
        project = project_of_label(client["label"])
        member = entry["members"].setdefault(project, realms.new_member(None, None, "adopted"))
        key = "client_id" if client["label"] == project else "staging_client_id"
        member[key] = client["client_id"]
    for project, member in entry["members"].items():
        block = block_of(project)
        if block is not None:
            member["deployed"], member["state"] = block, "active"
    _, entry["brand_digest"] = realm_brand(entry)
    entry["brand_assets"] = sorted({sha for m in entry["members"].values() if m["deployed"]
                                    and m["deployed"]["brand"] is not None
                                    for sha in m["deployed"]["brand_images"]})
    return entry


def reconcile(paths, idp: AdminClient, realm: str, *,
              block_of: Callable[[str], dict | None] | None = None,
              after_save: Callable[[], None] | None = None) -> list[str]:
    """Rebuild `realm`'s entry under the realm lock; the lines say what was rebuilt.
    `after_save` runs under the same lock once realms.json is written (the auth-host sites)."""
    block_of = block_of or (lambda project: deployed_block(paths, project, realm))
    lines: list[str] = []
    with realm_lock(paths, realm, "reconcile"):
        status = idp.call("realm.status", {"realm": realm})
        if status["state"] != "ready":
            raise ReconcileRefused(f"Realm {realm} is {status['state']} in the identity service, so its "
                                   f"record can't be rebuilt yet.", "Follow boxmunge health's fix for the realm, "
                                   "then reconcile again.")
        entry = rebuild_entry(status, block_of)
        with realms.file_lock(paths):   # the whole-file read-check-write, as realms.save_realm
            try:
                data = realms.load(paths) or realms.empty()
            except realms.RealmsFileError as exc:
                lines.append(f"realms.json could not be read ({exc}); it is rebuilt with realm {realm} only. "
                             f"Reconcile each other realm too (boxmunge identity realms lists them).")
                data = realms.empty()
            if data["realms"].get(realm, {}).get("state") == "retired":
                lines.append(f"realms.json recorded realm {realm} as retired, but the identity service still has "
                             f"it (not retired there), so it is rebuilt as a live realm. To retire it, run: sudo "
                             f"boxmunge-server identity retire {realm}")
            for project in entry["members"]:
                other = next((name for name, e in data["realms"].items()
                              if name != realm and project in e["members"]), None)
                if other is not None:
                    raise ReconcileRefused(
                        f"Project {project} has a client in realm {realm} but realms.json records it in realm "
                        f"{other}. Nothing was changed.",
                        f"Reconcile realm {other} first; if {project} belongs to {realm}, remove identity: "
                        f"from {project}, deploy, and report the stray client.")
            realms.put_entry(data, realm, entry)
            realms.save(paths, data)
        if after_save is not None:
            after_save()
    lines.append(f"Rebuilt realm {realm} from the identity service (revision {entry['revision']}, "
                 f"auth host {entry['auth_host']}).")
    for project, member in sorted(entry["members"].items()):
        clients = ", ".join(c for c in (member["client_id"], member["staging_client_id"]) if c)
        if member["state"] == "active":
            lines.append(f"  {project}: active (deployed with this realm; clients {clients}).")
        else:
            lines.append(f"  {project}: adopted (client {clients} is in the identity service, but {project} "
                         f"isn't deployed with this realm; its roles stay active).")
    if not entry["members"]:
        lines.append("  No member projects: the realm has no clients.")
    return lines
