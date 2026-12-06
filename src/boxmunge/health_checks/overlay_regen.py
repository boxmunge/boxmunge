# SPDX-License-Identifier: Apache-2.0
"""Health check: is every project's generated overlay this release's?

Warns for each project an upgrade recorded as pending regeneration
(regen_pending: its lock stayed held through the apply), and for each whose
compose.boxmunge.yml predates this release's overlay rules (overlay_stamp),
naming the redeploy that rewrites it. Either can fail the project's next
start (a Docker daemon restart, say). Warns, never errors: the fix is a
redeploy, not a platform rollback during probation. The record is root's:
run as deploy, only the overlays are checked.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge import regen_pending
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.overlay_stamp import GENERATION, read_stamp
from boxmunge.project_inventory import project_dir_names
from boxmunge.redeploy_hint import redeploy_or_bare

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "overlay-regen"


def _overlay_problem(paths: BoxPaths, name: str) -> str | None:
    try:
        stamp = read_stamp(paths, name)
    except OSError as e:
        return f"{name}: its compose.boxmunge.yml cannot be read safely ({e})"
    if stamp is None or stamp.generation >= GENERATION:
        return None
    return (f"{name}: its compose.boxmunge.yml predates this release's overlay rules "
            f"(generation {stamp.generation}, this release writes {GENERATION}); run "
            f"`{redeploy_or_bare(paths, name)}`")


def check_overlay_regen(paths: BoxPaths) -> HealthCheck:
    problems: list[str] = []
    skipped = None
    try:
        stale = regen_pending.pending(paths)
    except PermissionError as e:
        stale, skipped = {}, f"the pending-regeneration record needs root ({e})"
    except regen_pending.RecordError as e:
        stale = {}
        problems.append(f"{e}; while it cannot be read, the Docker patch installs nothing")
    problems += [f"{n}: the upgrade to {r} did not regenerate it (its lock stayed held), so it "
                 f"runs configs an older release wrote; run `{redeploy_or_bare(paths, n)}`"
                 for n, r in stale.items()]
    problems += [p for n in project_dir_names(paths) if n not in stale
                 for p in [_overlay_problem(paths, n)] if p is not None]
    if problems:
        return HealthCheck(NAME, "warn", "; ".join(problems))
    if skipped:
        return HealthCheck(NAME, "skip", f"overlays current; {skipped}")
    return HealthCheck(NAME, "ok", "every project's overlay is this release's")
