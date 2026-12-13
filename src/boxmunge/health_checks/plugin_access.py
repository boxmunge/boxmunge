# SPDX-License-Identifier: Apache-2.0
"""Report unavailable access files and consent whose names no longer exist."""
import os

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.plugin_access import ACCESS_INIT_COMMAND, BoxConsent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, read_snapshot, snapshot_projects
from boxmunge.plugin_policy import AccessUnavailable, BoxPolicy
from boxmunge import plugin_store
from boxmunge.project_registry import load_registered_projects, read_only_registry
from boxmunge.state import StateError


def check_plugin_access(paths):
    errors, warnings = [], []
    try:
        plugins = set(plugin_store.installed(paths))
    except (ValueError, OSError, StateError) as exc:
        return HealthCheck("plugin-access", "error", f"Cannot determine installed plugin identities: {exc}")
    try:
        BoxPolicy.load(paths)
    except AccessUnavailable as exc:
        errors.append(f"{exc}; plugins have no access until the file is repaired.")
    box = None
    if plugins or os.path.lexists(paths.config / "plugin-access.yml"):
        try:
            box = BoxConsent.load(paths)
        except AccessUnavailable as exc:
            errors.append(f"{exc}; plugins have no access. Initialize absent consent with `{ACCESS_INIT_COMMAND}`.")
    with read_only_registry():
        projects = load_registered_projects(paths) - plugins
    if box is not None:
        for project, entries in box.entries.items():
            if project != "*" and project not in projects:
                warnings.append(f"plugin-access.yml names missing project {project}.")
            for plugin in entries:
                if plugin not in plugins:
                    warnings.append(f"plugin-access.yml names plugin {plugin}, which is not installed.")
    try:
        snapshots = set(snapshot_projects(paths))
    except SnapshotUnavailable as exc:
        warnings.append(str(exc))
        snapshots = set()
    for project in sorted(projects | snapshots):
        try:
            _, consent = read_snapshot(paths, project)
        except SnapshotUnavailable as exc:
            warnings.append(str(exc))
            continue
        if project not in projects:
            warnings.append(f"plugin-consent/{project}.json names missing project {project}.")
        for plugin in consent.allow:
            if plugin not in plugins:
                warnings.append(f"plugin-consent/{project}.json names plugin {plugin}, which is not installed.")
    status = "error" if errors else "warn" if warnings else "ok"
    detail = "; ".join(errors + warnings) or "Plugin access files and consent names are usable."
    return HealthCheck("plugin-access", status, detail)
