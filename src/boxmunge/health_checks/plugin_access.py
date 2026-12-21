# SPDX-License-Identifier: Apache-2.0
"""Report unavailable access files and consent whose names no longer exist."""
import os

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_access_notices import current_notices, waiting_consent
from boxmunge.plugin_consent_snapshot import SnapshotUnavailable, current_snapshot, read_snapshot, snapshot_projects
from boxmunge.plugin_policy import AccessUnavailable, BoxPolicy
from boxmunge.plugin_root_flags import RootFlags
from boxmunge import plugin_store
from boxmunge.project_registry import load_registered_projects, read_only_registry
from boxmunge.project_inventory import _records_a_deploy
from boxmunge.paths import validate_project_name, InvalidProjectName
from boxmunge.state import StateError


def check_plugin_access(paths):
    errors, warnings, grants = [], [], []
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
            errors.append(f"{exc}; plugins have no access. An absent file is created by "
                          "`ui enable AUTH_HOST` over SSH; a damaged one needs the supervisor.")
    with read_only_registry():
        projects = load_registered_projects(paths) - plugins
    flags = None
    try:
        flags = RootFlags.load(paths)
        for project, entries in flags.sensitive.items():
            if project != "*" and project not in projects:
                warnings.append(f"plugin-root-flags.yml names missing project {project}.")
            for plugin, reads in entries.items():
                grants.append(f"Sensitive reads: {plugin} / {project}: {', '.join(sorted(reads))}")
                if plugin not in plugins:
                    warnings.append(f"plugin-root-flags.yml names plugin {plugin}, which is not installed.")
        if flags.security:
            grants.append(f"Security flags: {', '.join(sorted(flags.security))}")
        for plugin in sorted(flags.security - plugins):
            warnings.append(f"plugin-root-flags.yml names plugin {plugin}, which is not installed.")
    except AccessUnavailable as exc:
        errors.append(f"{exc}; plugins have no access until the file is repaired.")
    if box is not None:
        from boxmunge.plugin_grant_migration import migration_notices
        import re
        for line in current_notices(migration_notices(paths), box=box, flags=flags, projects=projects):
            if not line.startswith('WARNING:'):
                if line.startswith('INFO:'):
                    grants.append(line)
                continue
            missing = re.match(r'WARNING: (\S+): grant on nonexistent project (\S+) not migrated', line)
            if missing and (missing[1] not in plugins or missing[1] in box.entries.get(missing[2], {})
                            or missing[1] in box.entries.get('*', {})):
                continue
            if missing and missing[2] in projects:
                try:
                    _, consent = current_snapshot(paths, missing[2])
                except SnapshotUnavailable:
                    pass
                else:
                    if missing[1] in consent.allow or consent.wildcard:
                        continue
            skipped = re.match(r'WARNING: (\S+): consent snapshot skipped:', line)
            if skipped:
                if skipped[1] not in projects:
                    continue
                try:
                    current_snapshot(paths, skipped[1])
                except SnapshotUnavailable:
                    pass
                else:
                    continue
                if not _records_a_deploy(paths.project_deploy_state(skipped[1])):
                    continue
            warnings.append(line)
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
        if project in projects:
            try:
                validate_project_name(project)
            except InvalidProjectName:
                warnings.append(f"Legacy project {project} cannot publish a consent snapshot because its name "
                                "is reserved by the platform. Custom project consent is unavailable; "
                                "root box consent remains available.")
                continue
        if (project in projects and project not in snapshots
                and not _records_a_deploy(paths.project_deploy_state(project))):
            grants.append(f'{project}: not deployed yet; custom consent starts empty until its first deploy.')
            continue
        try:
            _, consent = read_snapshot(paths, project)
        except SnapshotUnavailable as exc:
            warnings.append(str(exc))
            continue
        if project not in projects:
            warnings.append(f"plugin-consent/{project}.json names missing project {project}.")
        if project in projects:
            try:
                current_snapshot(paths, project)
            except SnapshotUnavailable as exc:
                warnings.append(str(exc))
        for plugin in consent.allow:
            if plugin not in plugins:
                grants.append(waiting_consent(project, plugin))
    status = "error" if errors else "warn" if warnings else "ok"
    detail = "; ".join(errors + warnings + grants) or "Plugin access files and consent names are usable."
    return HealthCheck("plugin-access", status, detail)
