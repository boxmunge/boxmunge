# SPDX-License-Identifier: Apache-2.0
"""What a manifest may carry for a later boxmunge, and what this one ignores.

A rolled-back box can meet a manifest written for a newer boxmunge. Keys a
later release gives meaning to (`identity:` at the top level, `gate:` on a
route) are refused at deploy validation in a plugin manifest at any schema; a
project manifest may carry them from schema_version 5 (identity.manifest judges
them). A stored manifest is judged by its schema_version alone. Any other key
this boxmunge does not know draws a warning naming it, an error at schema 5.
"""
from typing import Any

from boxmunge.user_entries import USER_ENTRIES

RESERVED_TOP_LEVEL = ("identity",)
RESERVED_ROUTE = ("gate",)

# Every top-level key this boxmunge reads from a project manifest
# (PROJECT_CONVENTIONS.md, "Manifest Format"; admin_manifest; plugin consent).
PROJECT_KEYS = frozenset({
    "schema_version", "id", "project", "source", "repo", "ref", "hosts",
    "allow_wildcard_hosts", "proxied_hosts", "services", "security", "backup",
    "deploy", "container_updates", "staging", "admin", "plugins", USER_ENTRIES,
})
# A plugin release manifest's own keys (plugin_manifest.release_manifest).
PLUGIN_KEYS = frozenset({"plugin", "build"})


def reserved_message(key: str) -> str:
    where = "route `gate:`" if key in RESERVED_ROUTE else f"`{key}:`"
    return (f"{where} is reserved for a later boxmunge; remove it from manifest.yml "
            f"(this boxmunge ignores it) or upgrade boxmunge to use it.")


def reserved_keys(manifest: dict[str, Any]) -> list[str]:
    """The reserved keys `manifest` uses, each once, in a stable order."""
    found = [key for key in RESERVED_TOP_LEVEL if key in manifest]
    routes: list[Any] = []
    services = manifest.get("services")
    if isinstance(services, dict):
        for svc in services.values():
            if isinstance(svc, dict) and isinstance(svc.get("routes"), list):
                routes.extend(svc["routes"])
    plugin = manifest.get("plugin")
    if isinstance(plugin, dict):
        routes.append(plugin.get("routes"))
    for key in RESERVED_ROUTE:
        if any(isinstance(route, dict) and key in route for route in routes):
            found.append(key)
    return found


def reserved_problems(manifest: dict[str, Any]) -> list[str]:
    return [reserved_message(key) for key in reserved_keys(manifest)]


def unknown_keys(manifest: dict[str, Any]) -> list[Any]:
    """The top-level keys this boxmunge does not read, in a stable order."""
    known = PROJECT_KEYS | PLUGIN_KEYS if "plugin" in manifest else PROJECT_KEYS
    return sorted((key for key in manifest
                   if key not in known and key not in RESERVED_TOP_LEVEL), key=str)


def unknown_key_warnings(manifest: dict[str, Any]) -> list[str]:
    """A warning naming each top-level key this boxmunge does not read."""
    return [f"this boxmunge ignores {key}" for key in unknown_keys(manifest)]


def newest_schema(manifest: dict[str, Any]) -> int:
    """The newest schema_version this boxmunge supports for `manifest`."""
    from boxmunge.manifest import MAX_SCHEMA_VERSION
    from boxmunge.plugin_manifest import CURRENT_PLUGIN_SCHEMA_VERSION
    return CURRENT_PLUGIN_SCHEMA_VERSION if "plugin" in manifest else MAX_SCHEMA_VERSION


# A stored project manifest at schema 4 is refused like a too-new one, but
# upgrading boxmunge does not help: 4 is unassigned for projects.
SCHEMA_4_REASON = ("this project's manifest uses schema_version 4, which project manifests "
                   "skip; use schema_version 5")
SCHEMA_4_ACTION = "redeploy the project with schema_version 5 (upgrading boxmunge will not help)"
NEWER_ACTION = "upgrade boxmunge or redeploy a compatible manifest"


def action_for(reason: str) -> str:
    """What to do about a stored manifest `stored_problem` called newer."""
    return SCHEMA_4_ACTION if reason == SCHEMA_4_REASON else NEWER_ACTION


def stored_problem(manifest: dict[str, Any]) -> tuple[str, str] | None:
    """Why a stored manifest cannot be read by this boxmunge, or None.

    Returns (kind, detail): kind "newer" when it needs a newer boxmunge
    (a schema_version above the newest supported; a reserved key at an
    ordinary schema is a stray one this boxmunge ignored at deploy, so the
    project stays readable),
    "corrupt" when its schema_version is not a positive integer (a stored
    manifest passed validation at deploy, so that is damage, not authoring).
    """
    version = manifest.get("schema_version", 1)
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        return "corrupt", (f"its schema_version {version!r} is not a positive integer, "
                           f"which no boxmunge writes")
    newest = newest_schema(manifest)
    if version == 4 and "plugin" not in manifest:  # schema 4 is the plugin schema: unassigned for projects
        return "newer", SCHEMA_4_REASON
    if version > newest:
        return "newer", (f"this project's manifest uses schema_version {version}, newer "
                         f"than this boxmunge supports (up to {newest})")
    return None
