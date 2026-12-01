# SPDX-License-Identifier: Apache-2.0
"""The scan's look at a running staging copy.

Staging runs a staged release, with the project's secrets, at
staging.<host>. It is scanned like production's images: the deploy guard
judged it when it was staged, so this judges it again against today's
known-exploited lists. A copy that carries one is taken down (as a
quarantine takes it down with production), and the operator is told why.
A copy that cannot be judged (the scanner failed, an image is gone, the scan
was incomplete) is left up and reported. Each alert goes out once per
project and cause (project_alerts), not on every scan. Production is not
judged by it: a staged release is not what is serving. A copy made with
--allow-security-regression is judged like any other.
"""
from __future__ import annotations

import sys
from typing import TYPE_CHECKING

from boxmunge.commands.security_regression_guard import exploited_in_release
from boxmunge.commands.unstage_cmd import take_down_with_project
from boxmunge.docker_run import DockerError
from boxmunge.log import log_error
from boxmunge.manifest import ManifestError, load_manifest
from boxmunge.project_alerts import alert_once, clear_alert
from boxmunge.release_target import staging_release_target
from boxmunge.staged_release import SlotError, has_slot, release_dir, slot_dir
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

COMPONENT = "cve-scan"


def _unjudged(paths: BoxPaths, project: str, cause: str, why: str) -> None:
    """``cause`` is the stable kind (the alert's dedup key); ``why`` the text."""
    message = (f"{project}'s staging copy could not be scanned, so boxmunge cannot show it "
               f"carries no known-exploited finding: {why}. It was left up; unstage "
               f"{project} if it is not needed.")
    print(f"  WARN: {message}", file=sys.stderr)
    alert_once(paths, project, "staging-scan", {"cause": cause},
               title=f"{project}: staging could not be scanned", message=message,
               component=COMPONENT, priority=0)


def judge_staging(paths: BoxPaths, project: str) -> None:
    """Scan project's staging copy, if it has one, and take it down when it
    carries a known-exploited finding. Caller holds the project lock."""
    if not has_slot(paths, project):
        clear_alert(paths, project, "staging-scan")
        clear_alert(paths, project, "staging-down")
        return
    try:
        manifest = load_manifest(release_dir(slot_dir(paths, project)) / "manifest.yml")
        lines, unjudged = exploited_in_release(
            paths, staging_release_target(paths, project), manifest)
    except (ManifestError, SlotError, StateError, OSError, DockerError) as e:
        log_error(COMPONENT, f"{project}'s staging copy could not be scanned: {e}", paths,
                  project=project)
        _unjudged(paths, project, type(e).__name__, str(e))
        return
    if unjudged:
        _unjudged(paths, project, "scan-incomplete", " ".join(unjudged))
        return
    clear_alert(paths, project, "staging-scan")
    if not lines:
        return
    detail = "\n".join(lines)
    cause = take_down_with_project(project, paths, component=COMPONENT,
                                   why="its images carry a known-exploited finding")
    outcome = ("It was taken down; stage again once the release is fixed." if cause is None
               else f"Taking it down failed ({cause}); run 'unstage {project}'.")
    alert_once(paths, project, "staging-down", {"findings": lines, "failed": cause is not None},
               title=f"{project}: staging taken down",
               message=f"{project}'s staging copy carries a known-exploited finding.\n"
                       f"{detail}\n{outcome}",
               component=COMPONENT, priority=1)
