# SPDX-License-Identifier: Apache-2.0
"""Plugin declarations describe a grant request; only the operator grants it."""
from boxmunge.paths import validate_project_name, validate_storage_project_name


def validate(block):
    if not isinstance(block, dict) or set(block) != {"name", "api", "grant", "role", "routes", "projects"}:
        raise ValueError("plugin needs name, api, grant, role, routes and projects, with no extra fields.")
    validate_project_name(block["name"])
    if block["api"] != ">=1.0,<2.0":
        raise ValueError('plugin.api must be ">=1.0,<2.0" for this server API.')
    if block["grant"] not in ("observe", "operate"):
        raise ValueError("Plugins may request observe or operate only. Govern and platform are never grantable.")
    if block["role"] not in ("ui", "assistant", "service"):
        raise ValueError("plugin.role must be ui, assistant or service.")
    if block["role"] == "assistant" and block["grant"] != "observe":
        raise ValueError("Assistant plugins may request observe only.")
    routes = block["routes"]
    if not isinstance(routes, dict) or set(routes) != {"host"}:
        raise ValueError("plugin.routes needs one host label, such as ui.")
    validate_project_name(routes["host"])
    projects = block["projects"]
    if projects != "all":
        if (not isinstance(projects, list) or not projects or len(projects) > 256
                or any(not isinstance(p, str) for p in projects) or len(set(projects)) != len(projects)):
            raise ValueError("plugin.projects must be a nonempty unique project list or all.")
        for project in projects:
            validate_storage_project_name(project)
    return block


def problems(manifest):
    if "plugin" not in manifest:
        return []
    try:
        block = validate(manifest["plugin"])
        if block["name"] != manifest.get("project"):
            raise ValueError("plugin.name must equal the manifest's project name.")
        if "admin" in manifest:
            raise ValueError("A plugin cannot also expose project app endpoints.")
    except (ValueError, TypeError) as exc:
        return [str(exc)]
    return []


def release_manifest(manifest):
    if (not isinstance(manifest, dict) or set(manifest) - {"schema_version", "project", "plugin", "services"}
            or type(manifest.get("schema_version", 3)) is not int or manifest.get("schema_version", 3) != 3):
        raise ValueError("Plugin release manifest supports schema_version 3, project, plugin and the fixed ui service only. Remove hooks and ordinary project settings.")
    block = validate(manifest.get("plugin"))
    if manifest.get("project") != block["name"]:
        raise ValueError("Plugin name differs from its project. Ask its publisher to fix the release manifest.")
    if "services" in manifest and manifest["services"] != {"ui": {"port": 8000, "internal": True}}:
        raise ValueError("Plugin service must be ui with port 8000 and internal: true. Host routing is managed by the gate.")
    return block
