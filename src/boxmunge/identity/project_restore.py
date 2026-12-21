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
        holder = auth_host_list.read(paths).get(spec.auth_host)
    except StateError as exc:
        return [f"Realm {spec.realm} was not restored; its users are current. (WARNING: {exc})"]
    if holder == spec.realm:
        return [f"Realm {spec.realm} was not restored; its users are current."]
    if holder is not None:
        # An auth host can serve several realms, and the list names only the first, so
        # whether this box holds this one can't be read here (deploy can't read realms.json).
        return [f"Realm {spec.realm} was not restored: a project restore never changes identity data. If this "
                f"box has no data for it, restore it with sudo boxmunge-server identity restore {spec.realm} "
                f"<snapshot>."]
    return [f"This box has no identity data for realm {spec.realm}. Restore it with sudo boxmunge-server "
            f"identity restore {spec.realm} <snapshot>, or rebuild membership with identity reconcile "
            f"{spec.realm} after the identity service has data."]
