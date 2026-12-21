# SPDX-License-Identifier: Apache-2.0
"""The two platform mounts of one declared admin service, checked exactly."""
import copy
import os

import yaml

from boxmunge.admin_manifest import contract
from boxmunge.app_keys import AppKeys
from boxmunge.bind_sources import BindSourceError
from boxmunge.manifest import load_manifest

SOCKET_TARGET = "/run/boxmunge-admin"
KEY_TARGET = "/run/boxmunge-admin-keys"


def mounts(paths, manifest, *, keys=None):
    definition = contract(manifest)
    project = manifest["project"]
    keys = keys or AppKeys(paths)
    binding = keys.published(project)
    values = [
        {"type": "bind", "source": str(keys.socket_dir(project)), "target": SOCKET_TARGET,
         "read_only": False, "bind": {"create_host_path": False}},
        {"type": "bind", "source": str(keys.public_dir(project)), "target": KEY_TARGET,
         "read_only": True, "bind": {"create_host_path": False}},
    ]
    return definition["service"], binding, values


def add(paths, manifest, text, users, *, users_unresolved=False):
    service, binding, volumes = mounts(paths, manifest)
    if users_unresolved:
        print("  Admin socket UID/GID check deferred: scratch render before service users "
              "are decided.")
    else:
        owner = users.get(service).owner_ids() if service in users else None
        if owner != (binding["uid"], binding["gid"]):
            raise BindSourceError("Admin service UID/GID does not match its provisioned socket. Deploy normally sets this up. For repair, run sudo boxmunge-server ui app-keys provision PROJECT --uid UID --gid GID, then redeploy.")
    doc = yaml.safe_load(text)
    target = doc.setdefault("services", {}).setdefault(service, {})
    target.setdefault("volumes", []).extend(volumes)
    target.setdefault("environment", {}).update({"BOXMUNGE_ADMIN_SOCKET": SOCKET_TARGET + "/admin.sock",
                                               "BOXMUNGE_ADMIN_KEYS": KEY_TARGET + "/keys.json"})
    return yaml.safe_dump(doc, sort_keys=False)


def checked_model(paths, manifest, model, *, keys=None):
    """Remove only proven platform mounts from the ordinary project bind walk.

    The returned copy is used for checking filesystem inputs, never for a
    container start. Every other outside-project bind still fails the normal
    walk. A publisher's own compose.yml gets no exception from its validator.
    """
    if "admin" not in manifest:
        return model
    service, binding, expected = mounts(paths, manifest, keys=keys)
    desired = {v["target"]: v for v in expected}
    sources = {v["source"] for v in expected}
    result, found = copy.deepcopy(model), set()
    for name, spec in result.get("services", {}).items():
        kept = []
        for volume in spec.get("volumes", []):
            if not isinstance(volume, dict):
                kept.append(volume)
                continue
            target = volume.get("target")
            source = volume.get("source")
            if target not in desired and source not in sources:
                kept.append(volume)
                continue
            want = desired.get(target)
            if (name != service or want is None or target in found or volume.get("type") != "bind"
                    or source != want["source"] or bool(volume.get("read_only", False)) != want["read_only"]
                    or volume.get("bind", {}).get("create_host_path") is not False
                    or volume.get("bind", {}).get("propagation") not in (None, "rprivate")):
                raise BindSourceError("Admin socket/key mounts differ from the platform's private mounts. Remove custom admin mounts and redeploy over SSH.")
            found.add(target)
        if "volumes" in spec:
            spec["volumes"] = kept
    if found != set(desired):
        raise BindSourceError("Admin platform mounts are missing. Deploy normally sets up app keys. For repair, run sudo boxmunge-server ui app-keys provision PROJECT and redeploy.")
    user = model["services"][service].get("user")
    if user is not None and str(user) != f"{binding['uid']}:{binding['gid']}":
        raise BindSourceError("Admin service user differs from its socket identity. Deploy normally sets this up. For repair, run sudo boxmunge-server ui app-keys provision PROJECT with the matching numeric UID/GID, then redeploy.")
    return result


def existing_sources(paths, project, sources):
    manifest = load_manifest(paths.project_manifest(project))
    if "admin" not in manifest:
        return sources
    _, _, values = mounts(paths, manifest)
    allowed = {os.path.abspath(v["source"]): not v["read_only"] for v in values}
    kept = []
    for source, writable in sources:
        normalized = os.path.abspath(source)
        if normalized not in allowed:
            kept.append((source, writable))
        elif writable != allowed[normalized]:
            raise BindSourceError("Existing admin mount has the wrong write mode. Redeploy this project over SSH.")
    return kept
