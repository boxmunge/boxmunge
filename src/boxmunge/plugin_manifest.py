# SPDX-License-Identifier: Apache-2.0
"""Plugin release declarations keep access separate from plugin code."""
import re
from pathlib import PurePosixPath

from boxmunge.paths import validate_project_name
from boxmunge.plugin_grant_map import request
from boxmunge.closed_manifest import check_fields
from boxmunge.manifest_future import RESERVED_ROUTE, RESERVED_TOP_LEVEL, reserved_message


CURRENT_PLUGIN_SCHEMA_VERSION = 4
_SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)


def validate(block, *, schema_version=3):
    if type(schema_version) is not int or schema_version not in (3, 4):
        raise ValueError("Plugin release manifest supports schema_version 3 or 4.")
    required = {"name", "api", "role", "routes"}
    if schema_version == 3:
        required.add("grant")
    check_fields(block, "plugin", required, {"version", "source"} if schema_version == 4 else set())
    validate_project_name(block["name"])
    if block["api"] != ">=1.0,<2.0":
        raise ValueError('plugin.api must be ">=1.0,<2.0" for this server API.')
    if block["role"] not in ("ui", "assistant", "service"):
        raise ValueError("plugin.role must be ui, assistant or service.")
    if schema_version == 3:
        if block["grant"] is None:
            raise ValueError("plugin.grant needs observe or operate project lists, with at most one all.")
        request(block["grant"], role=block["role"])
    if "version" in block:
        version = block["version"]
        if not isinstance(version, str) or not _SEMVER.fullmatch(version):
            raise ValueError("plugin.version must be a semver string, for example 1.2.3.")
    if "source" in block:
        source = block["source"]
        check_fields(source, "plugin.source", {"dockerfile"})
        path = source["dockerfile"]
        if (not isinstance(path, str) or not path or len(path) > 256
                or not re.fullmatch(r"[A-Za-z0-9._/-]+", path)
                or any(not segment or segment.startswith("-") for segment in path.split("/"))
                or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
                or PurePosixPath(path) == PurePosixPath(".")):
            raise ValueError("plugin.source.dockerfile must be a relative file path inside the source tree.")
    routes = block["routes"]
    for key in RESERVED_ROUTE:
        if isinstance(routes, dict) and key in routes:
            raise ValueError(reserved_message(key))
    check_fields(routes, "plugin.routes", {"host"})
    validate_project_name(routes["host"])
    return block


def problems(manifest):
    if "plugin" not in manifest:
        return []
    try:
        if "plugins" in manifest:
            raise ValueError("A plugin manifest cannot declare plugins; consent belongs to ordinary projects.")
        block = validate(manifest["plugin"], schema_version=manifest.get("schema_version", 3))
        if block["name"] != manifest.get("project"):
            raise ValueError("plugin.name must equal the manifest's project name.")
        if "admin" in manifest:
            raise ValueError("A plugin cannot also expose project app endpoints.")
    except (ValueError, TypeError) as exc:
        return [str(exc)]
    return []


def release_manifest(manifest):
    for key in RESERVED_TOP_LEVEL:
        if isinstance(manifest, dict) and key in manifest:
            raise ValueError(reserved_message(key))
    check_fields(manifest, "", {"project", "plugin"}, {"schema_version", "services", "build"})
    if "build" in manifest:
        check_fields(manifest["build"], "build", set(), {"network"})
        if manifest["build"].get("network", "default") not in ("default", "none"):
            raise ValueError("Plugin build.network must be default or none.")
    block = validate(manifest.get("plugin"), schema_version=manifest.get("schema_version", 3))
    if manifest.get("project") != block["name"]:
        raise ValueError("Plugin name differs from its project. Ask its publisher to fix the release manifest.")
    if "services" in manifest and manifest["services"] != {"ui": {"port": 8000, "internal": True}}:
        raise ValueError("Plugin service must be ui with port 8000 and internal: true. Host routing is managed by the gate.")
    return {**block, "ignored_grant": "grant" in block}


def image_ref(release):
    """The image a release starts: a source image ID or a registry digest reference."""
    return release['image_id'] if release.get('kind') == 'source' else release['image']


def revision_of(release):
    """The content a release runs: a source commit or bundle sha256, or a registry digest."""
    if release.get('kind') == 'source':
        return release['commit_or_sha256']
    from boxmunge.supply_chain.refs import parse_image_ref
    return parse_image_ref(release['image']).digest


def validate_release(release):
    """Registry records predate kind; source records carry a local image ID."""
    if release is None:
        return
    if not isinstance(release, dict):
        raise ValueError('invalid plugin release')
    kind = release.get('kind', 'registry')
    if kind not in ('registry', 'source'):
        raise ValueError(f'Unknown plugin release.kind {kind!r}.')
    if kind == 'registry':
        return
    fields = {'kind', 'source', 'path', 'ref', 'commit_or_sha256', 'image_id', 'version', 'previous', 'role'}
    if set(release) - {'nonce', 'manifest_host', 'selector'} != fields:
        raise ValueError('Source plugin release must carry source, path, ref, commit_or_sha256, image_id, version, previous and role, with no publisher pin.')
    for field in ('source', 'path', 'ref', 'commit_or_sha256', 'image_id', 'version', 'role'):
        if not isinstance(release[field], str) or (not release[field] and field != 'ref'):
            raise ValueError(f'Source plugin release.{field} must be a string.')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', release['image_id']):
        raise ValueError('Source plugin release.image_id must be a local sha256 image ID.')
    if not re.fullmatch(r'(?:[0-9a-f]{40}|[0-9a-f]{64})', release['commit_or_sha256']):
        raise ValueError('Source plugin release.commit_or_sha256 must be a commit or bundle SHA256.')
    path = PurePosixPath(release['path'])
    if path.is_absolute() or '..' in path.parts or '\\' in release['path'] or '\x00' in release['path']:
        raise ValueError('Source plugin release.path must stay inside the source tree.')
    if release['role'] not in ('ui', 'assistant', 'service'):
        raise ValueError('Source plugin release.role is invalid.')
    if not _SEMVER.fullmatch(release['version']):
        raise ValueError('Source plugin release.version must be semver.')
    if 'nonce' in release and (not isinstance(release['nonce'], str) or not re.fullmatch('[0-9a-f]{32}', release['nonce'])):
        raise ValueError('Source plugin release.nonce must be 32 hex characters.')
    if 'manifest_host' in release:
        validate_project_name(release['manifest_host'])
    if 'selector' in release:
        selector = release['selector']
        if not isinstance(selector, dict):
            raise ValueError('Source selector must be a Git ref or bundle and sha256.')
        from boxmunge.plugin_redeploy import valid_ref, valid_bundle
        if set(selector) == {'ref'} and len(release['commit_or_sha256']) == 40:
            if selector['ref']:
                valid_ref(selector['ref'])
        elif set(selector) == {'bundle', 'sha256'} and len(release['commit_or_sha256']) == 64:
            valid_bundle(selector['bundle'])
            if selector['sha256'] != release['commit_or_sha256']:
                raise ValueError('Source selector sha256 differs from the recorded content.')
        else:
            raise ValueError('Source selector must match the recorded source kind.')
    previous = release['previous']
    if previous is not None:
        if not isinstance(previous, dict) or previous.get('previous') is not None or previous.get('kind') != 'source':
            raise ValueError('Source plugin previous must be one source release without history.')
        validate_release(previous)
        for key in ('source', 'path', 'role', 'nonce', 'manifest_host'):
            if previous.get(key) != release.get(key):
                raise ValueError(f'Source plugin previous differs in {key}.')


if __name__ == "__main__":
    from boxmunge.manifest_check import main
    raise SystemExit(main(release_manifest, "plugin release manifest"))
