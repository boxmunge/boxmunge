# SPDX-License-Identifier: Apache-2.0
"""Per-project app signing keys; explicit repair and maintenance commands."""
import os

from boxmunge.admin_manifest import contract
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.app_keys import AppKeys
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fileutil import LockError, project_lock
from boxmunge.lock_file import root_lock
from boxmunge.manifest import load_manifest
from boxmunge.paths import validate_project_name
from boxmunge.plugin_host import systemctl
from boxmunge.run_as import read_users
from boxmunge.userns.offset import DAEMON_REMAP_VALUE, daemon_json_userns, recorded_offset, required_offset, RemapError, NOT_REMAPPED, ETC


def run_app_keys(args, paths):
    if os.geteuid() != 0:
        raise PermissionError("App key changes need sudo boxmunge-server ui app-keys.")
    if args == ["heal"]:
        # Docker is not running yet at boot. Both durable remap sources must
        # agree; the relay checks the live daemon again before serving.
        offset = recorded_offset(paths)
        if offset is None:
            raise RemapError(NOT_REMAPPED)
        configured = daemon_json_userns(ETC)
        if (offset is None) != (configured is None) or (configured is not None and configured != DAEMON_REMAP_VALUE):
            raise RemapError("Docker remap configuration disagrees with its record. Run userns check over SSH before restoring app sockets.")
        heal(paths, offset)
        return
    if args and args[0] == "remove":
        parsed = parse_args("ui", args[1:], min_positional=1, max_positional=1)
        project = parsed.positional[0]
        with project_lock(project, paths), root_lock(paths, paths.upgrade_lock):
            AppKeys(paths).remove_unlocked(project)
        print("App signing key, verification files and socket removed. Remove admin from the manifest and redeploy before downgrading.")
        return
    if not args or args[0] not in ("provision", "rotate"):
        usage_error("ui", "app-keys needs provision PROJECT, rotate PROJECT, remove PROJECT, or heal")
    parsed = parse_args("ui", args[1:], options={"--uid", "--gid"}, min_positional=1, max_positional=1)
    from boxmunge.plugin_store import require_stable_platform
    require_stable_platform(paths)
    offset = required_offset(paths)
    project = parsed.positional[0]
    validate_project_name(project, paths=paths)
    given = [parsed.get("--uid"), parsed.get("--gid")]
    if any(v is not None for v in given):
        if any(v is None or not v.isascii() or not v.isdigit() for v in given):
            usage_error("ui", "Supply both --uid and --gid as positive decimal numbers")
        # Explicit ids need no installed admin block: this is the first-time
        # order, before the app is deployed with admin: in its manifest.
        uid, gid = map(int, given)
    else:
        definition = contract(load_manifest(paths.project_manifest(project)))
        users = read_users(paths, project)
        owner = users.get(definition["service"])
        ids = owner.owner_ids() if owner else None
        if ids is None:
            raise ValueError("The admin service has no recorded numeric user. Supply --uid UID --gid GID matching its service user, then redeploy.")
        uid, gid = ids
    # Deploy holds the project lock before its helper takes the upgrade lock.
    with project_lock(project, paths), root_lock(paths, paths.upgrade_lock):
        AppKeys(paths).provision_unlocked(project, uid, gid, offset, rotate=args[0] == "rotate")
        systemctl("enable", "--now", "boxmunge-app-admin.service")
        systemctl("enable", "--now", "boxmunge-apid-worker.socket")
    print("App verification files and private socket directory are ready. Redeploy the project to mount them. After a rotation, requests signed with the previous key stay valid until they expire (the previous key is kept for at least 65 seconds); queued actions pinned to it must be requested again.")


def heal(paths, offset):
    directory = paths.config / "app-keys"
    if not os.path.lexists(directory):
        return
    from boxmunge.fs_walk import open_dir_path
    fd = open_dir_path(directory)
    try:
        names = os.listdir(fd)
    finally:
        os.close(fd)
    keys = AppKeys(paths)
    audit = AuditLog(paths.audit_log, create=False)
    audit.append(audit_record("operator:supervisor", "ui.app_keys_heal", "accepted", params={}))
    try:
        for filename in names:
            if not filename.endswith(".key"):
                raise ValueError("Unknown file in config/app-keys. Inspect it over SSH before restoring app sockets.")
            project = filename[:-4]
            validate_project_name(project, paths=paths)
            try:
                with project_lock(project, paths):
                    binding = keys.binding(project)
                    keys.signer(project)
                    keys._runtime(project, offset + binding["uid"], offset + binding["gid"])
            except LockError:
                # A deploy or repair holds it and sets up this project's own key.
                print(f"Skipped {project}: another operation holds its lock; it sets up its own app key.")
    except BaseException:
        outcome(audit, paths, "operator:supervisor", "ui.app_keys_heal", "failed", {})
        raise
    outcome(audit, paths, "operator:supervisor", "ui.app_keys_heal", "succeeded", {})
