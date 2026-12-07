# SPDX-License-Identifier: Apache-2.0
"""A run is a plan, then its execution: `--dry-run` prints the plan and stops.

Each source's planner reads only, and returns a SourcePlan: the managed
files it would write or remove (each with the service act that follows a
change), the rotations it would ask for, and the closed log files it would
remove, identified by device and inode so a removal still finds its file
after a rotation renamed it. `execute` performs exactly those actions, in
order, and nothing else, so what `--dry-run` shows is what a run does.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import BoundsError, Layout

DAY_SECONDS = 86400.0


@dataclass(frozen=True)
class Config:
    """Make `path` hold `text` (None: remove it), then `then` (the service act)."""
    path: Path
    text: str | None
    service: str                       # e.g. "restart crowdsec"
    then: Callable[[], None]
    make_parent: bool = False
    detail: str = ""                   # e.g. auditd's disk use at most
    remove_parent: bool = False        # boxmunge made the directory: remove it when empty


@dataclass(frozen=True)
class Rotate:
    what: str                          # e.g. "rename crowdsec.log aside; reload crowdsec"
    run: Callable[[], None]


@dataclass(frozen=True)
class Remove:
    """A closed log file to remove (horizon.goes)."""
    where: Path
    name: str                          # its name when planned
    ident: tuple[int, int]
    first: float                       # epoch seconds
    last: float                        # newest record (or last write)
    size: int
    rotated_from: str | None = None    # an active file the plan rotates first


Action = Config | Rotate | Remove


@dataclass(frozen=True)
class Kept:
    """A file holding records older than the limit, kept because younger
    ones share it (no purge): removable on `removable`, or now with --purge-now."""
    where: Path
    name: str                          # the file kept (after this run's rotation)
    first: float
    last: float
    removable: float


@dataclass
class SourcePlan:
    source: str
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)   # files left in place, and why
    kept: list[Kept] = field(default_factory=list)

    def judge(self, horizon, where: Path, name: str, st: os.stat_result, first: float,
              last: float, rotated_from: str | None = None,
              rotated_to: str | None = None) -> None:
        """Add the closed (or about to be rotated) file's fate: removed,
        kept past the limit, or nothing to say. A file this run rotates is
        written until now, and is removed by this run only when purging;
        kept, it is named as it will be after the rotation (`rotated_to`)."""
        if first >= horizon.cutoff:
            return
        if rotated_from is not None:
            last = max(last, horizon.now.timestamp())
        if not horizon.goes(first, last):
            self.kept.append(Kept(where, rotated_to or name, first, last,
                                  horizon.removable_on(last)))
            return
        self.actions.append(Remove(where, name, files.ident_of(st), first, max(last, first),
                                   st.st_size, rotated_from))


def _day(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def describe(action: Action, cutoff: float | None, *, done: bool) -> str:
    if isinstance(action, Config):
        verb = ("wrote" if done else "write") if action.text is not None else \
               ("removed" if done else "remove")
        detail = f" ({action.detail})" if action.detail else ""
        return f"{verb} {action.path}{detail}; {action.service}"
    if isinstance(action, Rotate):
        return f"{'rotated' if done else 'rotate'}: {action.what}"
    span = max(action.last - action.first, 0.0)
    young = max(action.last - cutoff, 0.0) if cutoff is not None else 0.0
    how = f" (after rotating {action.rotated_from})" if action.rotated_from else ""
    return (f"{'removed' if done else 'remove'} {action.where / action.name}{how}: "
            f"{_day(action.first)} .. {_day(action.last)} ({span / DAY_SECONDS:.1f} days), "
            f"{action.size} bytes; {young / DAY_SECONDS:.1f} days of it are within the limit")


def describe_kept(kept: Kept) -> str:
    return (f"kept {kept.where / kept.name}: holds lines older than the limit "
            f"(from {_day(kept.first)}); removable on {_day(kept.removable)}, "
            f"or now with --purge-now")


@dataclass
class Executed:
    done: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    removed: int = 0
    gone: int = 0              # planned for removal, unlinked by something else first


def execute(plan: SourcePlan, cutoff: float | None, layout: Layout) -> Executed:
    """Run the plan's actions in order; stop the source at its first failure.
    Every planned removal is accounted for: removed, or already gone.

    Each file to remove is held open from the start: its inode number then
    cannot be reused by a file created meanwhile (Linux reuses one at once,
    and a restart here can have journald delete and create files), so the
    file removed is the very one planned, and one unlinked by something else
    shows as such (no links left)."""
    out = Executed()
    held = {id(a): files.hold(a.where, a.name, a.ident)
            for a in plan.actions if isinstance(a, Remove)}
    try:
        _run_actions(plan, cutoff, layout, held, out)
    finally:
        for fd in held.values():
            if fd is not None:
                os.close(fd)
    return out


def _run_actions(plan: SourcePlan, cutoff: float | None, layout: Layout,
                 held: dict[int, int | None], out: Executed) -> None:
    for action in plan.actions:
        try:
            if isinstance(action, Config):
                if not files.sync_then(action.path, action.text, layout, action.then,
                                       make_parent=action.make_parent):
                    continue     # someone made the change meanwhile: nothing to restart
                if action.remove_parent:
                    files.remove_dir_if_empty(action.path.parent)
            elif isinstance(action, Rotate):
                action.run()
            elif not _remove(action, held[id(action)]):
                out.gone += 1
                out.done.append(f"already gone: {action.where / action.name} (removed by "
                                f"journald or another process before this run reached it)")
                continue
            else:
                out.removed += 1
        except Exception as e:   # one source's failure never stops the others
            out.problems.append(failure(e))
            break
        out.done.append(describe(action, cutoff, done=True))


def failure(e: Exception) -> str:
    """A source's failure, as reported: a BoundsError says why itself."""
    return str(e) if isinstance(e, BoundsError) else f"unexpected {type(e).__name__}: {e}"


def _remove(action: Remove, held: int | None) -> bool:
    """True when removed; False when something else unlinked it first."""
    if held is None or os.fstat(held).st_nlink == 0:
        return False
    fd = files.open_dir(action.where)
    if fd is None:
        raise BoundsError(f"{action.where} vanished before {action.name} was removed")
    try:
        name = files.find_ident(fd, action.ident, prefer=action.name)
        if name is None:
            return False         # moved out of the directory or unlinked just now
        if action.rotated_from is not None and name == action.rotated_from:
            raise BoundsError(f"{action.where / name} was not rotated as planned; left in place")
        return files.remove_same(fd, name, action.ident, action.where)
    finally:
        os.close(fd)
