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

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from boxmunge.log_bounds import files, scrub
from boxmunge.log_bounds.base import BoundsError, Layout, ServiceFailed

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
    restart_only: bool = False         # the file reads as wanted; its service is unconfirmed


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


@dataclass(frozen=True)
class Scrub:
    """Blank, in place, the lines of a json-file log segment past the cutoff
    (scrub.py): each run of whole lines (offset, length, sha256 of the bytes
    planned) becomes spaces of the same length, newlines kept."""
    where: Path
    name: str
    ident: tuple[int, int]
    runs: tuple[tuple[int, int, str], ...]
    lines: int
    first: float | None                # None: only a torn blank is finished
    last: float | None
    kept: int = 0                      # lines past the cutoff kept for a held project
    canary: Callable[[], None] | None = None   # after an active segment: docker logs still reads it

    @property
    def nbytes(self) -> int:
        return sum(length for _, length, _ in self.runs)


Action = Config | Rotate | Remove | Scrub


@dataclass(frozen=True)
class Kept:
    """A file holding records older than the limit, kept because younger
    ones share it (no purge): removable on `removable`, or now with --purge-now."""
    where: Path
    name: str                          # the file kept (after this run's rotation)
    first: float
    last: float
    removable: float
    active: str | None = None          # its name now, when this run rotates it first


@dataclass(frozen=True)
class Held:
    """A file the run would rotate or remove, kept because a preservation
    hold keeps its source (holding.hold_back)."""
    where: Path
    name: str
    first: float
    last: float
    hold_ids: tuple[str, ...]


@dataclass
class SourcePlan:
    source: str
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)   # files left in place, and why
    # Standing conditions a run cannot fix and does not fail on (a project's
    # own log driver choice, say): printed and kept for health.
    warnings: list[str] = field(default_factory=list)
    kept: list[Kept] = field(default_factory=list)
    held: list[Held] = field(default_factory=list)
    hold_ids: tuple[str, ...] = ()     # the open holds that keep this source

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
        if st.st_nlink != 1:
            self.notes.append(f"{where / name} has {st.st_nlink} links: never removed, "
                              f"whatever its age")
            return
        if not horizon.goes(first, last):
            self.kept.append(Kept(where, rotated_to or name, first, last,
                                  horizon.removable_on(last),
                                  name if rotated_from is not None else None))
            return
        self.actions.append(Remove(where, name, files.ident_of(st), first, max(last, first),
                                   st.st_size, rotated_from))


def _day(when: float) -> str:
    return datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def describe(action: Action, cutoff: float | None, *, done: bool) -> str:
    if isinstance(action, Config):
        verb = ("wrote" if done else "write") if action.text is not None else \
               ("removed" if done else "remove")
        if action.restart_only:
            verb = ("retried the service of" if done else
                    "retry the service of (a failed restart left boxmunge's change in)")
        detail = f" ({action.detail})" if action.detail else ""
        return f"{verb} {action.path}{detail}; {action.service}"
    if isinstance(action, Rotate):
        return f"{'rotated' if done else 'rotate'}: {action.what}"
    if isinstance(action, Scrub):
        span = (f" from {_day(action.first)} to {_day(action.last)}"
                if action.first is not None else "")
        torn = "" if action.lines else "a line a stopped run had begun to blank"
        kept = (f"; {action.kept} older line(s) kept for a held project"
                if action.kept else "")
        return (f"{'blanked' if done else 'blank'} {torn or f'{action.lines} line(s)'}"
                f"{span} in {action.where / action.name} ({action.nbytes} bytes, in place: "
                f"the file's size is unchanged){kept}")
    span = max(action.last - action.first, 0.0)
    young = max(action.last - cutoff, 0.0) if cutoff is not None else 0.0
    if action.rotated_from:
        what = (f"the rotated copy of {action.where / action.rotated_from} "
                f"(after rotating {action.rotated_from})")
    else:
        what = str(action.where / action.name)
    return (f"{'removed' if done else 'remove'} {what}: "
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
    blanked: int = 0           # json-file lines blanked in place
    gone: int = 0              # planned, but moved or removed by something else first
    not_attempted: int = 0     # planned, but the source stopped at a failure first
    new_since_preview: int = 0 # planned, but not in the preview the operator confirmed
    hold_failed: int = 0       # planned, but could not be held open (replaced meanwhile)
    # path -> {"sha", "error", "attempted"}: a change whose service failed on
    # it (attempted), or one skipped for an earlier such failure.
    failed_configs: dict[str, dict] = field(default_factory=dict)


@dataclass(frozen=True)
class Limits:
    """What a run may do beyond its plan. `only`: the identities (preview_key)
    of the files a confirmed --purge-now preview listed; nothing else is
    removed. `skip`: managed files whose same change made their service fail
    recently, not retried by an unattended run."""
    only: frozenset[tuple] | None = None
    skip: dict[str, dict] = field(default_factory=dict)    # path -> {"sha", "error"}


def preview_key(action: "Remove") -> tuple:
    """What a confirmed preview matches a removal by: device, inode and name,
    and the size of a closed file (an active one grows while the question
    waits), so an inode number reused under another name cannot match."""
    return (*action.ident, action.name, None if action.rotated_from else action.size)


def text_sha(text: str | None) -> str:
    return hashlib.sha256((text if text is not None else "\0removed").encode()).hexdigest()


def execute(plan: SourcePlan, cutoff: float | None, layout: Layout,
            limits: Limits = Limits()) -> Executed:
    """Run the plan's actions in order; stop the source at its first failure.
    Every planned removal is accounted for: removed, already gone, new since
    the preview, or not attempted.

    Each file to remove is held open from the start: its inode number then
    cannot be reused by a file created meanwhile (Linux reuses one at once,
    and a restart here can have journald delete and create files), so the
    file removed is the very one planned, and one unlinked by something else
    shows as such (no links left). A file that cannot be held (replaced by a
    link or a second hard link since it was planned, say) is that action's
    problem; every descriptor taken is closed, whatever happens."""
    out = Executed()
    held: dict[int, int | None] = {}
    try:
        for action in plan.actions:
            if isinstance(action, Remove):
                if limits.only is not None and preview_key(action) not in limits.only:
                    continue              # not removed: counted when its turn comes
                try:
                    held[id(action)] = files.hold(action.where, action.name, action.ident)
                except Exception as e:   # left in place, reported; the rest goes on
                    out.hold_failed += 1
                    out.problems.append(f"{action.where / action.name} not removed: "
                                        f"{failure(e)}")
                    held[id(action)] = _UNHOLDABLE
        _run_actions(plan, cutoff, layout, held, out, limits)
    finally:
        for fd in held.values():
            if fd is not None and fd >= 0:
                os.close(fd)
    return out


_UNHOLDABLE = -1


def _run_actions(plan: SourcePlan, cutoff: float | None, layout: Layout,
                 held: dict[int, int | None], out: Executed, limits: Limits) -> None:
    for at, action in enumerate(plan.actions):
        try:
            if isinstance(action, Config):
                if not _config(action, layout, out, limits):
                    continue
            elif isinstance(action, Scrub):
                # One segment's trouble is its own: the source's other files go on.
                try:
                    done = scrub.blank(action, layout)
                except BoundsError as e:
                    out.problems.append(str(e))
                    continue
                if done is None:
                    out.gone += 1
                    out.done.append(f"already gone: {action.where / action.name} (removed "
                                    f"by dockerd's rotation before this run reached it)")
                    continue
                out.blanked += done
            elif isinstance(action, Rotate):
                action.run()
            elif limits.only is not None and preview_key(action) not in limits.only:
                out.new_since_preview += 1
                out.done.append(f"not removed: {action.where / action.name} is new since the "
                                f"preview you confirmed; run --purge-now again to see it")
                continue
            elif held.get(id(action)) == _UNHOLDABLE:
                continue                  # reported (and counted) when it could not be held
            elif not _remove(action, held.get(id(action))):
                out.gone += 1
                out.done.append(f"already gone: {action.where / action.name} (moved or "
                                f"removed by journald or another process before this run "
                                f"reached it)")
                continue
            else:
                out.removed += 1
        except Exception as e:   # one source's failure never stops the others
            out.problems.append(failure(e))
            out.not_attempted += sum(1 for a in plan.actions[at + 1:] if isinstance(a, Remove))
            if isinstance(action, Remove):
                out.not_attempted += 1
            break
        out.done.append(describe(action, cutoff, done=True))


def _config(action: Config, layout: Layout, out: Executed, limits: Limits) -> bool:
    """Write one managed file and restart its service. False when nothing was
    done: the change was made meanwhile. A change whose service failed on it
    recently is not retried by an unattended run (raises, naming that
    failure); a failure to write is an ordinary problem, retried next run."""
    sha = text_sha(action.text)
    earlier = limits.skip.get(str(action.path))
    if earlier is not None and earlier.get("sha") == sha:
        out.failed_configs[str(action.path)] = {"sha": sha, "error": earlier.get("error"),
                                                "attempted": False}
        raise BoundsError(f"{action.path}: not retried: the same change made its service fail "
                          f"at a recent run ({earlier.get('error')}). The daily run retries it a "
                          f"week after that failure; fix the cause, then run `sudo "
                          f"boxmunge-server retention-apply` by hand, which retries now")
    if action.restart_only:
        try:
            action.then()
        except BoundsError as e:
            out.failed_configs[str(action.path)] = {"sha": sha, "error": str(e),
                                                    "attempted": True}
            raise ServiceFailed(f"{action.path} still holds boxmunge's change from a run whose "
                                f"restart and restore both failed, and its service still "
                                f"fails on it: {e}") from e
        return True
    try:
        if not files.sync_then(action.path, action.text, layout, action.then,
                               make_parent=action.make_parent):
            return False     # someone made the change meanwhile: nothing to restart
    except ServiceFailed as e:
        out.failed_configs[str(action.path)] = {"sha": sha, "error": str(e), "attempted": True}
        raise
    if action.remove_parent:
        files.remove_dir_if_empty(action.path.parent)
    return True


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
