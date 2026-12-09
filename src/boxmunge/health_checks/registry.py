# SPDX-License-Identifier: Apache-2.0
"""Health check: registry entries left behind by an unfinished removal."""

from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.paths import is_platform_name
from boxmunge.platform_names import rename_recommendation
from boxmunge.project_registry import (
    forget_advice, missing_among, read_registry, unfinished_removals,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


def check_registry_drift(paths: BoxPaths) -> HealthCheck:
    """Warn for each registered name left behind by an unfinished removal
    (no project directory, but deploy, scan or health state). A name never
    deployed is just awaiting its first deploy: ok."""
    names = read_registry(paths).names
    recommendations = "; ".join(
        f"Existing project {name} keeps working in the platform namespace. " + rename_recommendation(name)
        for name in sorted(names) if is_platform_name(name))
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
