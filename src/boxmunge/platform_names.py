# SPDX-License-Identifier: Apache-2.0
"""Exact platform DNS names used when checking legacy project aliases.

Keep the concrete container names here, rather than treating the entire
boxmunge namespace as a collision. Tests compare them with shipped Compose
and plugin models. Offline helpers have no network and register no DNS name.
Source builder names, image tags and stopped retention names are defined
here too; builders use the default bridge and retention uses network none,
so neither adds a name to the proxy DNS collision set.
"""
from __future__ import annotations

import os
import re
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass

from boxmunge.paths import is_platform_name
from boxmunge.proxy_names import routed_services

PLATFORM_CONTAINERS = frozenset({"boxmunge-caddy", "boxmunge-system", "boxmunge-gate"})

# Caddy/system use their Compose file directory's default project name;
# the gate uses explicit -p, and each plugin uses its own registered name.
PLATFORM_COMPOSE_PROJECTS = frozenset({"caddy", "system", "boxmunge-gate"})


def plugin_builder_name(plugin: str) -> str:
    """The plugin's buildx worker, on the default bridge without proxy DNS."""
    from boxmunge.paths import validate_project_name
    validate_project_name(plugin)
    return f"boxmunge-build-{plugin}"


def _plugin_image_suffix(plugin: str, image: str) -> str:
    from boxmunge.paths import validate_project_name
    validate_project_name(plugin)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError("Plugin retention requires a local sha256 image ID.")
    return image[7:19]


def plugin_image_tag(plugin: str, image: str) -> str:
    return f"boxmunge-plugin/{plugin}:{_plugin_image_suffix(plugin, image)}"


def plugin_retention_name(plugin: str, image: str) -> str:
    """A stopped image anchor with network none and no proxy DNS alias."""
    return f"boxmunge-plugin-keep-{plugin}-{_plugin_image_suffix(plugin, image)}"


def platform_names(paths, *, plugins=None) -> frozenset[str]:
    """The platform's fixed names and every installed plugin's actual name."""
    from boxmunge.plugin_store import installed
    return PLATFORM_CONTAINERS | {f"boxmunge-plugin-{name}" for name in (
        installed(paths) if plugins is None else plugins)}


def platform_compose_projects(paths, *, plugins=None) -> frozenset[str]:
    from boxmunge.plugin_store import installed
    return PLATFORM_COMPOSE_PROJECTS | set(installed(paths) if plugins is None else plugins)


@dataclass(frozen=True)
class Collision:
    message: str
    remedy: str


def compose_project_collision(paths, project, *, plugins=None) -> Collision | None:
    if project not in platform_compose_projects(paths, plugins=plugins):
        return None
    plugin = project not in PLATFORM_COMPOSE_PROJECTS
    return Collision(
        f"Project {project} equals the {'plugin' if plugin else 'platform'} Compose project "
        f"{project}; it is reserved for {'a plugin' if plugin else 'the platform'}. "
        "Its up --remove-orphans could remove the platform container",
        ("Use plugin install/remove for the plugin lifecycle. " if plugin else "")
        + f"Do not deploy or stage this ordinary project; plan its migration to a different name. "
        + rename_recommendation(project, required=True) + " Then run `upgrade-check` again.")


def alias_collision_details(project, service, alias, staging) -> Collision:
    return Collision(
        f"Project {project} service {service} has {'staging' if staging else 'production'} "
        f"proxy alias {alias}, which equals the platform name {alias}",
        f"take and verify `backup {project}` and retain its snapshots; rename service "
        f"{service} in both source manifest.yml and compose.yml, update service "
        f"references while retaining its persistent volume declarations; publish "
        f"the corrected git ref or upload its bundle, then `stage {project}`; verify its routes and data before `promote {project}`, "
        "then run `upgrade-check` again. Alternatively, plan a new project name: "
        + rename_recommendation(project))


def project_alias_collisions(paths, project, manifest):
    return [alias_collision_details(project, *collision)
            for collision in alias_collisions(project, manifest, platform_names(paths))]


def require_project_names(paths, project, manifest):
    collisions = project_alias_collisions(paths, project, manifest)
    name = compose_project_collision(paths, project)
    if name:
        collisions.insert(0, name)
    if collisions:
        raise ValueError("\n".join(f"{c.message}. {c.remedy}" for c in collisions))



@contextmanager
def locked_platform_projects(paths):
    """Serialize alias admission with in-flight legacy deploys until publish.

    New namespace registrations are refused, so the candidate set cannot
    grow while these locks are acquired. Plugin names are outside this
    namespace: the installer's own project lock is always disjoint.
    """
    from boxmunge.fileutil import LockError, project_lock
    from boxmunge.project_registry import read_registry
    with ExitStack() as locks:
        try:
            for project in sorted(read_registry(paths).names):
                if is_platform_name(project):
                    locks.enter_context(project_lock(project, paths))
        except LockError as e:
            raise ValueError(f"Cannot reserve plugin aliases while a legacy project is busy: {e} "
                             "Retry plugin install after its current operation finishes.") from e
        yield

def require_plugin_names(paths, plugin, *, installed_plugins=None):
    """Check both deployed and actual staged aliases before publishing a UI."""
    from boxmunge.manifest import ManifestError, load_manifest
    from boxmunge.plugin_store import installed
    from boxmunge.project_registry import read_registry
    from boxmunge.staged_release import release_dir, slot_dir
    names = platform_names(paths, plugins=(plugin,)) - PLATFORM_CONTAINERS
    current = installed(paths) if installed_plugins is None else installed_plugins
    for project in sorted(read_registry(paths).names - set(current)):
        if project == plugin:
            # The pending plugin would take this ordinary Compose project.
            raise ValueError(f"Project {project} equals the plugin Compose project {plugin}; "
                             "choose another plugin name or migrate the ordinary project first. "
                             + rename_recommendation(project))
        if not is_platform_name(project):
            continue  # only this prefix can form boxmunge-plugin-* aliases
        manifests = [(paths.project_manifest(project), False),
                     (release_dir(slot_dir(paths, project)) / "manifest.yml", True)]
        for path, staged in manifests:
            if not os.path.lexists(path):
                continue
            try:
                manifest = load_manifest(path)
            except ManifestError as e:
                raise ValueError(f"Cannot check project {project}'s platform aliases: {e}. "
                                 f"Restore its manifest and run validate {project} before installing the plugin.") from e
            # Production reserves its corresponding staging names too; a
            # staged release can declare different services, checked here.
            collisions = alias_collisions(project, manifest, names)
            if staged:
                collisions = [c for c in collisions if c[2]]
            if collisions:
                c = alias_collision_details(project, *collisions[0])
                raise ValueError(f"{c.message}. {c.remedy}")


def registered_platform_projects(paths) -> tuple[str, ...]:
    """Read existing registrations without creating a registry during readiness."""
    from boxmunge.project_registry import read_only_registry, read_registry
    with read_only_registry():
        return tuple(sorted(name for name in read_registry(paths).names if is_platform_name(name)))



def registered_compose_projects(paths, *, plugins=None):
    """Exact stack-name conflicts, including older now-invalid registry lines.

    Root-registered plugins legitimately own their own Compose projects and
    are maintained separately by plugin heal, not ordinary project deploy.
    """
    from boxmunge.plugin_store import installed
    from boxmunge.project_registry import read_registry
    registry = read_registry(paths)
    names = registry.names | {line.strip() for line in registry.unparsed}
    current = set(installed(paths) if plugins is None else plugins)
    return sorted(names & (platform_compose_projects(paths, plugins=current) - current))


def alias_collisions(project: str, manifest: dict, names: frozenset[str]):
    """Exact production/staging aliases, with their service and environment."""
    return [(service, alias, staging)
            for service in routed_services(manifest) for staging in (False, True)
            if (alias := f"{project}{'-staging' if staging else ''}-{service}") in names]


def rename_recommendation(project: str, *, required=False) -> str:
    """Optional project migration: signed snapshots remain bound to the old name."""
    opening = (f"Move {project} to a different ordinary project name before deploying: " if required
               else f"When convenient, plan a move of {project} to an ordinary project name: ")
    cleanup = ("retire only the old ordinary application's containers after verifying their IDs and labels; "
               "do not run project-delete or Compose down on the shared project, because they can remove platform containers."
               if required else f"run `project-delete {project}`. No rename is required for this existing registration.")
    return (opening +
            f"take and verify `backup {project}` and retain its existing signed snapshots; "
            "register the new name with `project-add <new-name>`, update the source "
            "manifest's project field, assign a new project ULID (remove id before bundling), "
            "and use a temporary non-conflicting hostname before `prod-deploy <new-name>`. "
            "Migrate data using the application's backup/restore procedure; signed snapshots "
            f"remain bound to {project} and cannot simply be renamed for the new project. "
            "Verify the new project's routes and a new backup/restore, plan the hostname cutover, then "
            + cleanup)
