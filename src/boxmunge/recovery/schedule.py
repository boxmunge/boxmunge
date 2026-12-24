# SPDX-License-Identifier: Apache-2.0
"""The weekly rehearsal (boxmunge-rehearsal.timer), one project a week, and
the health tick's tidy-up after a run that was killed.

It is on when an off-site backup is set up, unless the owner turned it off
(`rehearse schedule off`), for the box or for a project. It is never tried
again within the week: a run that could not be made is recorded, and the next
one is a week away.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from boxmunge.host_config_alert import load_for_job
from boxmunge.log import log_operation
from boxmunge.paths import BoxPaths
from boxmunge.recovery import cleanup, evidence, switch
from boxmunge.recovery.run import COMPONENT, rehearse
from boxmunge.state import StateError


def run_scheduled(paths: BoxPaths, echo: Callable[[str], None] = print) -> dict[str, Any] | None:
    """The record of the project whose turn it was, or None when there is
    nothing to do. A project whose record is damaged has no turn; with no
    other to take, that is the error. Raises ConfigError, StateError, OSError,
    AlreadyRunning."""
    if not load_for_job(paths, COMPONENT, reads=("backup_remote",)).get("backup_remote"):
        echo("rehearse: no off-site backup is set up, so there is nothing to rehearse")
        return None
    if not switch.load(paths).on:
        echo("rehearse: the weekly rehearsal is off (rehearse schedule on turns it on)")
        return None
    turns, damaged = evidence.rotation(paths)
    left_out = evidence.left_out(paths)
    skipped = {p: e for p, e in damaged.items() if p not in left_out}
    if not turns and skipped:
        raise StateError("; ".join(skipped.values()))
    for project, error in skipped.items():
        echo(f"rehearse: {project} has no turn: {error}")
    if not turns and left_out:
        echo(f"rehearse: the weekly rehearsal is off for {', '.join(left_out)}, "
             "and no other project has a backup off-site")
        return None
    if not turns:
        echo("rehearse: no project has a backup off-site yet")
        return None
    echo(f"rehearse: {turns[0]}")
    return rehearse(paths, turns[0], evidence.SCHEDULED, echo=echo)


def tick(paths: BoxPaths) -> None:
    """Close and clear what a killed run left. A live run holds the run lock
    and is left alone. The lock is taken only when there is something to do,
    so that a tick does not turn away a run that starts meanwhile."""
    if not paths.rehearsal_runs.exists():   # made by the first run, and kept
        return
    if not (cleanup.left_over(paths) or evidence.marked_running(paths)
            or cleanup.strays(paths)):
        return
    try:
        with evidence.run_lock(paths):
            closed = evidence.marked_running(paths)
            for project in closed:
                evidence.close_interrupted(paths, project)
            cleared = cleanup.sweep(paths)
    except evidence.AlreadyRunning:
        return
    if cleared or closed:
        log_operation(COMPONENT, f"Tidied up after an interrupted rehearsal: "
                                 f"{', '.join(cleared or closed)}", paths)
