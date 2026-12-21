# SPDX-License-Identifier: Apache-2.0
"""Project lifecycle-state aggregation.

Unifies the multiple "this project is intentionally not running" state
files (paused, CVE-quarantined, a userns migration) behind a single
is_blocked() predicate.
Callers consult this once before mutating compose state — operator-
initiated flows refuse loudly, cron-driven flows skip with a structured
log entry.

Adding a new lifecycle state (e.g. scheduled-maintenance) means
extending BlockReason here; callers don't change.
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from enum import Enum
from typing import Any

from boxmunge.cmd_hint import cmd_hint
from boxmunge.cve.quarantine import is_quarantined, read_quarantine_state
from boxmunge.pause import awaiting_deploy, is_paused, read_paused_state
from boxmunge.paths import BoxPaths
from boxmunge.redeploy_hint import deploy_ways
from boxmunge.userns.marker import SHIM, migration_in_progress


class BlockReason(Enum):
    PAUSED = "paused"
    QUARANTINED = "quarantined"
    MIGRATING = "migrating"  # the Docker daemon's userns migration (userns.marker)


@dataclass(frozen=True)
class Block:
    """Why a project is currently blocked from mutating compose ops."""

    reason: BlockReason
    detail: dict[str, Any]  # state-file content (paused_at, cve_id, etc.)
    refuse_message: str     # operator-facing error for REFUSE flows
    skip_message: str       # log_operation message for SKIP flows


def is_blocked(project_name: str, paths: BoxPaths) -> Block | None:
    """Return a Block describing why the project is intentionally not
    running, or None if it's free to mutate.

    A userns migration in progress (or stopped part-way) comes first: the
    daemon and the project's data are between two states, and nothing but
    the migration may start or change it. Then quarantine takes precedence
    over pause if both state files exist (a quarantine landing on a paused
    project is rare but reachable; the security action is the more-specific
    one).
    """
    finish = migration_in_progress(paths)
    if finish is not None:
        return Block(
            reason=BlockReason.MIGRATING,
            detail={"finish": finish},
            refuse_message=(
                f"Project '{project_name}' cannot be changed while the Docker daemon's "
                f"user-namespace migration is in progress or stopped part-way. The "
                f"supervisor finishes it: {SHIM} {finish}"),
            skip_message=(f"Skipped '{project_name}': a userns migration is in progress "
                          f"({SHIM} {finish} finishes it)"),
        )
    return lifecycle_block(project_name, paths)


def lifecycle_block(project_name: str, paths: BoxPaths) -> Block | None:
    """is_blocked without the migration: what the migration's own bring-up
    honours (a paused or quarantined project stays down)."""
    if is_quarantined(project_name, paths):
        state = read_quarantine_state(project_name, paths) or {}
        cve = state.get("cve_id", "<unknown>")
        return Block(
            reason=BlockReason.QUARANTINED,
            detail=state,
            refuse_message=(
                f"Project '{project_name}' is CVE-quarantined ({cve}). "
                f"Deploy a fixed release (prod-deploy or promote; its "
                f"images are scanned first), or run `boxmunge security "
                f"resume {project_name}` once the images it would start "
                f"are clean."
            ),
            skip_message=(
                f"Skipped quarantined project '{project_name}' — deploy a "
                f"fixed release or use `boxmunge security resume` to lift"
            ),
        )
    if is_paused(project_name, paths):
        state = read_paused_state(project_name, paths) or {}
        if state.get("awaiting_deploy") is True:
            return Block(
                reason=BlockReason.PAUSED,
                detail=state,
                refuse_message=(
                    f"Project '{project_name}' is paused, awaiting a deploy (`resume "
                    f"{project_name} --no-start`): it stays down behind its maintenance "
                    f"page until a deploy ({deploy_ways(paths, project_name)}), "
                    f"`promote {project_name}` or "
                    f"`rollback {project_name}` starts it, or `{cmd_hint(f'resume {project_name}')}` "
                    f"does."
                ),
                skip_message=(f"Skipped paused project '{project_name}' (awaiting a "
                              f"deploy: {deploy_ways(paths, project_name)})"),
            )
        return Block(
            reason=BlockReason.PAUSED,
            detail=state,
            refuse_message=(
                f"Project '{project_name}' is paused. "
                f"Run `{cmd_hint(f'resume {project_name}')}` to bring back "
                f"online."
            ),
            skip_message=f"Skipped paused project '{project_name}'",
        )
    return None


def migration_refusal(what: str, paths: BoxPaths) -> str | None:
    """Why `what` may not run now, for a command that changes the box but
    no one project (self-test), or None."""
    finish = migration_in_progress(paths)
    if finish is None:
        return None
    return (f"{what} cannot run while the Docker daemon's user-namespace migration is in "
            f"progress or stopped part-way. The supervisor finishes it: {SHIM} {finish}")


def refuse_if_blocked(project_name: str, paths: BoxPaths, *,
                      ships_fix: bool = False, staging: bool = False,
                      rollback: bool = False) -> bool:
    """Print the refusal and return True if the project is blocked.

    Operate cores call this under the project lock, immediately before
    they mutate: a pause or quarantine that completed while the caller
    waited for the lock must win (see boxmunge.fileutil, "Lock order").

    ``ships_fix``: a deploy, promote or stage (``staging``), which may
    carry the fix for a quarantine. A quarantine alone lets it through,
    because it scans the images its release would start before anything
    starts and refuses if a quarantine-level finding remains
    (commands/quarantine_gate). A pause is the operator's own decision and
    still refuses, unless the operator handed it to the next deploy
    (`resume --no-start`, pause.awaiting_deploy): a production deploy, or a
    ``rollback`` (and the data restore inside it), ends it once its start
    has run (commands/deploy_handover); a stage leaves it. A quarantine
    refuses a rollback: its images are not scanned.
    """
    block = is_blocked(project_name, paths)
    if block is None:
        return False
    if block.reason is BlockReason.MIGRATING or not (ships_fix or rollback) \
            or (rollback and block.reason is BlockReason.QUARANTINED):
        print(f"ERROR: {block.refuse_message}", file=sys.stderr)
        return True
    paused = is_paused(project_name, paths)
    if paused and not awaiting_deploy(project_name, paths):
        print(f"ERROR: {paused_refusal(project_name, block)}", file=sys.stderr)
        return True
    if block.reason is BlockReason.QUARANTINED:
        print(f"  {project_name} is CVE-quarantined ({block.detail.get('cve_id', '<unknown>')}"
              f"): the images this release would start are scanned before anything "
              f"starts, and the release is refused if a quarantine-level finding remains.")
    if paused:
        print(f"  {project_name} is paused, awaiting a deploy: staging does not end the "
              f"pause; `promote {project_name}` does." if staging else
              f"  {project_name} is paused, awaiting this {'rollback' if rollback else 'deploy'}"
              f": the pause ends once its containers start; until then the maintenance "
              f"page stays up.")
    return False


def paused_refusal(project_name: str, block: Block) -> str:
    """A deploy of a paused project: the pause is handed to it first."""
    if block.reason is not BlockReason.QUARANTINED:
        return block.refuse_message
    return (f"Project '{project_name}' is paused and CVE-quarantined. To deploy a fixed "
            f"release: `{cmd_hint(f'resume {project_name} --no-start')}` (it starts nothing), "
            f"then `{cmd_hint('prod-deploy ' + project_name)}` of an uploaded fix (or "
            f"`{cmd_hint('prod-deploy ' + project_name + ' --redeploy')}`; a git project: "
            f"`{cmd_hint('prod-deploy ' + project_name + ' --ref <its deployed commit>')}` to rebuild the installed release on fixed "
            f"base images): its images are scanned first, and "
            f"once it starts it ends the pause and lifts the quarantine. Or, once the "
            f"images it runs are clean: `{cmd_hint(f'security resume {project_name}')}` (it stays "
            f"paused), then `{cmd_hint(f'resume {project_name}')}`.")
