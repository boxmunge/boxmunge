# SPDX-License-Identifier: Apache-2.0
"""The scan's look at a running staging copy.

Staging runs a staged release, with the project's secrets, at
staging.<host>. It is scanned like production's images: the deploy guard
judged it when it was staged, so this judges it again against today's
known-exploited lists. A copy that carries one is taken down (as a
quarantine takes it down with production), and the operator is told why.
Production is not judged by it: a staged release is not what is serving.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from boxmunge.commands.security_regression_guard import exploited_in_release
from boxmunge.commands.unstage_cmd import take_down_with_project
from boxmunge.docker_run import DockerError
from boxmunge.log import log_error, log_warning
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.notify import notify
from boxmunge.release_target import staging_release_target
from boxmunge.staged_release import SlotError, has_slot, release_dir, slot_dir
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "cve-scan"


def judge_staging(paths: BoxPaths, project: str) -> None:
    """Scan project's staging copy, if it has one, and take it down when it
    carries a known-exploited finding. Caller holds the project lock. A copy
    that cannot be judged is reported, not left unmentioned."""
    if not has_slot(paths, project):
        return
    try:
        manifest = load_manifest(release_dir(slot_dir(paths, project)) / "manifest.yml")
        lines = exploited_in_release(paths, staging_release_target(paths, project), manifest)
    except (ManifestError, SlotError, StateError, OSError, DockerError) as e:
        message = f"{project}'s staging copy could not be scanned: {e}"
        print(f"  WARN: {message}", file=sys.stderr)
        log_error(COMPONENT, message, paths, project=project)
        return
    if not lines:
        return
    detail = "\n".join(lines)
    log_warning(COMPONENT, f"{project}'s staging copy carries a known-exploited finding",
                paths, project=project, detail={"problems": lines})
    if take_down_with_project(project, paths, component=COMPONENT,
                              why="its images carry a known-exploited finding"):
        outcome = "It was taken down; stage again once the release is fixed."
    else:
        outcome = f"Taking it down failed; run 'unstage {project}'."
    notify(paths, f"{project}: staging taken down",
           f"{project}'s staging copy carries a known-exploited finding.\n{detail}\n{outcome}",
           component=COMPONENT, project=project, priority=1)
