# SPDX-License-Identifier: Apache-2.0
"""Health check: registry entries left behind by an unfinished removal."""

from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.paths import is_platform_name
from boxmunge.platform_names import compose_project_collision, registered_compose_projects, rename_recommendation
from boxmunge.project_registry import (
    forget_advice, missing_among, read_registry, unfinished_removals,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths



def _recommendation(paths, name, conflicts, plugins):
    collision = compose_project_collision(paths, name, plugins=plugins) if name in conflicts else None
    if collision:
        return f"{collision.message}. {collision.remedy}"
    if is_platform_name(name):
        return f"Existing project {name} keeps working in the platform namespace. " + rename_recommendation(name)
    return None

def check_registry_drift(paths: BoxPaths) -> HealthCheck:
    """Warn for each registered name left behind by an unfinished removal
    (no project directory, but deploy, scan or health state). A name never
    deployed is just awaiting its first deploy: ok."""
    registry = read_registry(paths)
    names = registry.names
    from boxmunge.plugin_store import installed
    plugins = set(installed(paths))
    conflicts = set(registered_compose_projects(paths, plugins=plugins))
    recommendations = "; ".join(
        advice for name in sorted((names | {line.strip() for line in registry.unparsed}) - plugins)
        if (advice := _recommendation(paths, name, conflicts, plugins)))
    def detail_with_recommendations(detail):
        return detail + ("; " + recommendations if recommendations else "")
    unfinished = unfinished_removals(names, paths)
    if unfinished:
        return HealthCheck(name="registry", status="warn",
                           detail=detail_with_recommendations("; ".join(forget_advice(n) for n in unfinished)))
    awaiting = missing_among(names, paths)
    detail = (f"awaiting first deploy: {', '.join(awaiting)}" if awaiting
              else "every registered project has a directory")
    return HealthCheck(name="registry", status="ok", detail=detail_with_recommendations(detail))
