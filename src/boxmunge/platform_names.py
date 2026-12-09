# SPDX-License-Identifier: Apache-2.0
"""Exact platform DNS names used when checking legacy project aliases.

Keep the concrete container names here, rather than treating the entire
boxmunge namespace as a collision. Tests compare them with shipped Compose
and plugin models. Offline helpers have no network and register no DNS name.
"""
from __future__ import annotations

from boxmunge.paths import is_platform_name
from boxmunge.proxy_names import routed_services

PLATFORM_CONTAINERS = frozenset({"boxmunge-caddy", "boxmunge-system", "boxmunge-gate"})


def platform_names(paths) -> frozenset[str]:
    """The platform's fixed names and every installed plugin's actual name."""
    from boxmunge.plugin_store import installed
    return PLATFORM_CONTAINERS | {f"boxmunge-plugin-{name}" for name in installed(paths)}


def registered_platform_projects(paths) -> tuple[str, ...]:
    """Read existing registrations without creating a registry during readiness."""
    from boxmunge.project_registry import read_only_registry, read_registry
    with read_only_registry():
        return tuple(sorted(name for name in read_registry(paths).names if is_platform_name(name)))


def alias_collisions(project: str, manifest: dict, names: frozenset[str]):
    """Exact production/staging aliases, with their service and environment."""
    return [(service, alias, staging)
            for service in routed_services(manifest) for staging in (False, True)
            if (alias := f"{project}{'-staging' if staging else ''}-{service}") in names]


def rename_recommendation(project: str) -> str:
    """Optional project migration: signed snapshots remain bound to the old name."""
    return (f"When convenient, plan a move of {project} to an ordinary project name: "
            f"take and verify `backup {project}` and retain its existing signed snapshots; "
            "register the new name with `project-add <new-name>`, update the source "
            "manifest's project field, assign a new project ULID (remove id before bundling), "
            "and use a temporary non-conflicting hostname before `prod-deploy <new-name>`. "
            "Migrate data using the application's backup/restore procedure; signed snapshots "
            f"remain bound to {project} and cannot simply be renamed for the new project. "
            "Verify the new project's routes and a new backup/restore, plan the hostname cutover, then run "
            f"`project-delete {project}`. No rename is required for this existing registration.")
