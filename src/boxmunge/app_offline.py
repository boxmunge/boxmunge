# SPDX-License-Identifier: Apache-2.0
"""Why a project has no production app to read from, in words a dashboard
shows as they are.

App reads (app.catalog, app.data) go to the production app's private admin
listener. A project that is not deployed (only staged, or not yet at all)
has no production manifest and no listener; a paused, quarantined or
monitor-stopped one has a manifest but its containers are stopped. Those
are known states, not faults: the relay refuses them with code `conflict`
(the project's state forbids it) and details `{"state": ...}`, one of
STATES, instead of a declaration or transport error. Staging has no admin
listener of its own (its compose overlay mounts no admin socket or key), so
a staged release cannot be read here.
"""
from __future__ import annotations

import os

from boxmunge.api.result import AppError, ErrorCode

STAGED, NOT_DEPLOYED, PAUSED, QUARANTINED, STOPPED = "staged", "not_deployed", "paused", "quarantined", "stopped"
STATES = (STAGED, NOT_DEPLOYED, PAUSED, QUARANTINED, STOPPED)


def refusal(project: str, endpoint: str, state: str) -> AppError:
    message = {
        STAGED: f"{project} isn't live yet, so there's no production app to read from. "
                "Its app data shows here once the staged release is made live.",
        NOT_DEPLOYED: f"{project} isn't deployed yet, so there's no app to read from.",
        PAUSED: f"{project} is paused, so its app isn't running to read from. Resume it to see its data.",
        QUARANTINED: f"{project} is offline (quarantined), so its app isn't running to read from.",
        STOPPED: f"{project} was stopped after failing its health checks, so its app isn't running "
                 "to read from. Open its logs to see why.",
    }[state]
    error = AppError(ErrorCode.CONFLICT, project, endpoint, message)
    error.details = {"state": state}
    return error


def undeployed(paths, project: str) -> str | None:
    """STAGED or NOT_DEPLOYED while the project has no production manifest."""
    if os.path.lexists(paths.project_manifest(project)):
        return None
    from boxmunge.staged_release import slot_dir
    return STAGED if (slot_dir(paths, project) / "meta.json").is_file() else NOT_DEPLOYED


def stopped(paths, project: str) -> str | None:
    """PAUSED, QUARANTINED or STOPPED while production's containers are meant
    to be down; None when they are meant to run."""
    if paths.project_quarantine_state(project).exists():
        return QUARANTINED
    if paths.project_paused_state(project).exists():
        return PAUSED
    from boxmunge.commands.health_state import is_monitor_stopped
    from boxmunge.state import StateError
    try:
        return STOPPED if is_monitor_stopped(project, paths) else None
    except (OSError, StateError, ValueError):
        return None   # unknown: the caller's own error stands
