# SPDX-License-Identifier: Apache-2.0
"""What a project restore says about its realm (brief D-J, §4.1).

A project restore restores the app's data only. It never touches the identity
service, the journal, realms.json or identity.env, so it never changes who
can sign in. It runs as deploy, which can't read realms.json: whether this
box holds the realm is read from the deploy-readable auth-host list that
realms.json derives (auth_host_list).
"""
from __future__ import annotations

from boxmunge.identity import auth_host_list


def realm_lines(paths, project: str) -> list[str]:
    from boxmunge.identity.manifest import parse
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.state import StateError
    try:
        spec, errors = parse(load_manifest(paths.project_manifest(project)))
    except ManifestError as exc:
        return [f"WARNING: {project}'s manifest can't be read ({exc}), so its realm can't be named. A project "
                f"restore never restores identity data."]
    if spec is None or errors:
        return []
    try:
        held = spec.auth_host in auth_host_list.read(paths)
    except StateError as exc:
        return [f"Realm {spec.realm} was not restored; its users are current. (WARNING: {exc})"]
    if held:
        return [f"Realm {spec.realm} was not restored; its users are current."]
    return [f"This box has no identity data for realm {spec.realm}. Restore it with sudo boxmunge-server "
            f"identity restore {spec.realm} <snapshot>, or rebuild membership with identity reconcile "
            f"{spec.realm} after the identity service has data."]
