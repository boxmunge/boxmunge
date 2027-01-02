# SPDX-License-Identifier: Apache-2.0
"""Whether the weekly rehearsal runs: for the box, and for each project
(state/rehearsal-schedule.json).

Both are on until the owner turns them off. The file is changed under the
registry lock, as the end of one project of a name and the start of another
change it too: a new project never starts with an old one's switch.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from boxmunge.fileutil import registry_lock
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError, read_state, write_state


@dataclass(frozen=True)
class Switches:
    on: bool = True                                      # the box's
    off: dict[str, str] = field(default_factory=dict)    # project -> since when


def load(paths: BoxPaths) -> Switches:
    """Raises StateError."""
    state = read_state(paths.rehearsal_schedule)
    on, off = state.get("on", True), state.get("off", {})
    if not isinstance(on, bool):
        raise StateError(f"{paths.rehearsal_schedule}: 'on' is not true or false")
    if not isinstance(off, dict) or not all(isinstance(at, str) for at in off.values()):
        raise StateError(f"{paths.rehearsal_schedule}: 'off' is not a list of projects with "
                         f"their times")
    return Switches(on, off)


def _save(paths: BoxPaths, switches: Switches) -> None:
    write_state(paths.rehearsal_schedule, {"on": switches.on, "off": switches.off})


def set_box(paths: BoxPaths, on: bool) -> None:
    """The projects' own switches stay as they are."""
    with registry_lock(paths):
        _save(paths, Switches(on, load(paths).off))


def set_project(paths: BoxPaths, project: str, on: bool) -> None:
    with registry_lock(paths):
        now = load(paths)
        off = {name: at for name, at in now.off.items() if name != project}
        if not on:
            off[project] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        _save(paths, Switches(now.on, off))


def forget(paths: BoxPaths, project: str) -> None:
    """Drop the project's switch and what its rehearsals showed. The caller
    holds the registry lock. A damaged file is left: it turns nothing off,
    and health says to remove it. Raises OSError."""
    unlink_nofollow(paths.project_recovery_state(project), missing_ok=True)
    try:
        now = load(paths)
    except StateError as e:
        log_warning("rehearse", f"The weekly run's switch was not looked at: {e}", paths,
                    project=project)
        return
    if project in now.off:
        _save(paths, Switches(now.on, {n: at for n, at in now.off.items() if n != project}))


def leave_out(project: str) -> str:
    """What to say of a project no rehearsal can pass as it is."""
    return (f"If that cannot change, `boxmunge rehearse schedule off {project}` leaves "
            f"{project} out of the weekly run")
