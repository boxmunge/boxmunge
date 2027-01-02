# SPDX-License-Identifier: Apache-2.0
"""A read-only connection probe for a declared private admin listener."""
import os

from boxmunge.admin_manifest import contract
from boxmunge.app_keys import AppKeys
from boxmunge.app_socket import connect
from boxmunge.paths import DEFAULT_ROOT, validate_project_name
from boxmunge.state import StateError
from boxmunge.userns.offset import RemapError


def listener(paths, project, manifest, *, local=False):
    validate_project_name(project, paths=paths)
    if not manifest.get("admin"):
        return None
    remedy = (f"Start the SDK listener on BOXMUNGE_ADMIN_SOCKET for {project}; "
              f"inspect logs {project} over SSH. If its identity changed, run "
              f"ui app-keys provision {project} with the service UID/GID, then redeploy.")
    try:
        contract(manifest)
        if os.geteuid() != 0 and not local:
            if paths.root != DEFAULT_ROOT:
                raise StateError("This listener needs the installed host API or supervisor account to check it.")
            from boxmunge.access import caller
            if caller.is_deploy_session(os.environ):
                if why := caller.key_project_refusal(paths, "check", project):
                    raise StateError(why)
            from boxmunge.api.local_rpc import Client
            return Client().call("operator", {"operation": "app.health", "value": project})
        from boxmunge.userns.offset import required_offset
        keys = AppKeys(paths)
        binding, offset = keys.binding(project), required_offset(paths)
        peer = connect(keys.socket_dir(project) / "admin.sock", uid=offset + binding["uid"],
                       gid=offset + binding["gid"], timeout=1)
        peer.close()
        return {"status": "ok", "message": "Declared admin listener accepts private connections."}
    except (OSError, StateError, RemapError, ValueError, KeyError) as exc:
        return {"status": "warning", "message": f"Declared admin listener unavailable: {exc}. {remedy}"}
