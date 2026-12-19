# SPDX-License-Identifier: Apache-2.0
"""journald: a drop-in with an age backstop and daily files, and the daily vacuum.

The drop-in keeps journald's own size caps and adds MaxFileSec=1day (a file
spans at most a day) and MaxRetentionSec=<max_age> (journald's own backstop,
should the timer stop). journald is restarted only when the drop-in changes.

The enforcer is the run itself. `journalctl --vacuum-time` judges a file by
its newest entry, so a file spanning weeks (any written before the setting)
would keep weeks-old entries; instead each run rotates when an active file's
first entry is over a day old (horizon.rotate_before), then judges each
archived file by its first and last entries (horizon.goes). A file's first
entry comes from its header (head_entry_realtime, systemd's documented
JOURNAL_FILE_FORMAT); for an archived name it must agree with the time the
name carries (journald names an archive after its header), and a file whose
header is not a journal header or disagrees is reported and kept.
"""
from __future__ import annotations

import os
import re
import stat
import struct
from dataclasses import dataclass
from pathlib import Path

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import MARK, BoundsError, Layout
from boxmunge.log_bounds.plan import Config, Rotate, SourcePlan
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "journal"
UNIT = "systemd-journald"
_SIGNATURE = b"LPKSHHRH"
_HEADER = 200            # through tail_entry_realtime (offset 192)
_STATE_ARCHIVED = 2
_ARCHIVED = re.compile(r".+@[0-9a-f]{32}-[0-9a-f]{16}-(?P<head>[0-9a-f]{16})\.journal")
_DISPOSED = re.compile(r".+@(?P<when>[0-9a-f]{16})-[0-9a-f]{16}\.journal~")
_BOUND_KEY = re.compile(r"\s*(MaxRetentionSec|MaxFileSec)\s*=")
# Where journald reads its drop-ins, in its order of precedence for one name.
_DROPIN_DIRS = ("/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d",
                "/usr/local/lib/systemd/journald.conf.d", "/usr/lib/systemd/journald.conf.d")
_ACTIVE = re.compile(r"[^@]+\.journal")


# In the drop-in when boxmunge made journald.conf.d/ for it: removing the
# drop-in then removes the directory too, if nothing else is in it.
MADE_DIR = "# boxmunge made this directory for this file; it goes with it when empty.\n"


def render(horizon: Horizon | None, made_dir: bool = False,
           held: bool = False) -> str | None:
    """While a preservation hold keeps the journal, without MaxRetentionSec:
    journald then deletes nothing by age (its size caps still apply)."""
    if horizon is None:
        return None
    if held:
        return (f"{MARK}\n" + (MADE_DIR if made_dir else "") +
                f"# A preservation hold keeps the journal: no age bound while it is open\n"
                f"# (`sudo boxmunge-server hold list`). journald's size caps are unchanged.\n"
                f"[Journal]\n"
                f"MaxFileSec=1day\n")
    return (f"{MARK}\n" + (MADE_DIR if made_dir else "") +
            f"# Age bounds; journald's size caps are unchanged. The daily run removes\n"
            f"# archived files whose last entry is past max_age minus one day.\n"
            f"[Journal]\n"
            f"MaxRetentionSec={horizon.days}day\n"
            f"MaxFileSec=1day\n")


def plan(layout: Layout, host, horizon: Horizon | None, held: bool = False) -> SourcePlan:
    out = SourcePlan(SOURCE)
    path = layout.journald_dropin
    current = files.read_config(path)
    if current is not None and not current.startswith(MARK + "\n"):
        if horizon is None:
            return out            # someone else's file, and nothing of ours to revert
        raise BoundsError(f"{path} exists without boxmunge's first line, so it is someone "
                          f"else's; boxmunge will not replace or remove it. Move it aside "
                          f"(its settings into another drop-in); "
                          f"the daily log-retention run (04:30) then applies it")
    made_dir = (MADE_DIR in current) if current is not None else not path.parent.is_dir()
    wanted = render(horizon, made_dir, held)
    if current != wanted or str(path) in layout.unconfirmed:
        service = f"restart {UNIT}" + (
            " (journald may then remove some of the files listed below itself, by its "
            "MaxRetentionSec: they show as already gone)" if wanted and not held else "")
        out.actions.append(Config(path, wanted, service,
                                  lambda: host.restart_checked(UNIT), make_parent=True,
                                  remove_parent=wanted is None and made_dir,
                                  restart_only=wanted == current))
    if horizon is None:
        return out
    _conflicts(layout, out)
    dirs = _journal_dirs(layout)
    if not dirs:
        raise BoundsError(f"no journal directory found ({', '.join(map(str, layout.journal_dirs))})")
    try:
        _plan_vacuum(dirs, host, horizon, out)
    finally:
        for fd, _ in dirs:
            os.close(fd)
    return out


def _conflicts(layout: Layout, out: SourcePlan) -> None:
    """Other files setting the keys ours sets. journald.conf and a drop-in
    sorting before ours are overridden by it (a note); one sorting after
    overrides it (a problem: the bound may not hold). Never edited."""
    ours = layout.journald_dropin.name
    found: dict[str, Path] = {}
    for d in _DROPIN_DIRS:
        fd = files.open_dir(layout.at(d))
        if fd is None:
            continue
        try:
            for name in files.entries(fd):
                if name.endswith(".conf") and name not in found:
                    found[name] = layout.at(d) / name
        finally:
            os.close(fd)
    candidates = [(None, layout.at("/etc/systemd/journald.conf"))] + sorted(found.items())
    for name, path in candidates:
        if name == ours:
            continue
        try:
            text = files.read_config(path)
        except BoundsError as e:
            out.problems.append(str(e))
            continue
        keys = sorted({m[1] for m in map(_BOUND_KEY.match, (text or "").splitlines()) if m})
        if not keys:
            continue
        if name is not None and name > ours:
            out.problems.append(f"{path} sets {', '.join(keys)} and is read after boxmunge's "
                                f"{ours}, so it overrides the bound; boxmunge leaves it alone")
        else:
            out.notes.append(f"{path} sets {', '.join(keys)}, which boxmunge's {ours} "
                             f"overrides")


def _journal_dirs(layout: Layout) -> list[tuple[int, Path]]:
    """Each machine (and namespace) directory under the journal roots."""
    found: list[tuple[int, Path]] = []
    try:
        for top in layout.journal_dirs:
            fd = files.open_dir(top)
            if fd is None:
                continue
            try:
                for name in files.entries(fd):
                    try:
                        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    except FileNotFoundError:
                        continue                  # vanished meanwhile
                    sub = files.open_dir(top / name) if stat.S_ISDIR(st.st_mode) else None
                    if sub is not None:
                        found.append((sub, top / name))
            finally:
                os.close(fd)
    except BaseException:
        for sub, _ in found:
            os.close(sub)
        raise
    return found


@dataclass(frozen=True)
class _Header:
    state: int
    entries: int
    head_us: int         # first entry, epoch microseconds
    tail_us: int         # last entry
    st: os.stat_result

    @property
    def head(self) -> float:
        return self.head_us / 1e6

    @property
    def tail(self) -> float:
        return self.tail_us / 1e6


def _header(dir_fd: int, name: str, where: Path) -> _Header:
    data, st = files.read_head(dir_fd, name, where, _HEADER)
    if len(data) < _HEADER or data[:8] != _SIGNATURE:
        raise BoundsError(f"{where / name} has no journal header; left in place")
    entries, = struct.unpack_from("<Q", data, 152)
    head, tail = struct.unpack_from("<QQ", data, 184)
    return _Header(data[16], entries, head, tail, st)


def _plan_vacuum(dirs: list[tuple[int, Path]], host, horizon: Horizon, out: SourcePlan) -> None:
    rotate, start = False, len(out.actions)
    for fd, where in dirs:
        for name in files.entries(fd):
            try:
                if _ACTIVE.fullmatch(name):
                    h = _header(fd, name, where)
                    if h.entries and h.head < horizon.rotate_before:
                        rotate = True
                        out.judge(horizon, where, name, h.st, h.head, max(h.tail, h.head),
                                  rotated_from=name,
                                  rotated_to=f"{name[:-8]}@…-{h.head_us:016x}.journal")
                    continue
                h = _closed(fd, name, where)
                if h is not None and h.entries:
                    out.judge(horizon, where, name, h.st, h.head, max(h.tail, h.head))
            except BoundsError as e:
                out.problems.append(str(e))
    if rotate:
        out.actions.insert(start, Rotate("the journal (journalctl --rotate)",
                                         host.journal_rotate))


def _closed(fd: int, name: str, where: Path) -> _Header | None:
    """The header of an archived or disposed journal file; None for any other name."""
    archived = _ARCHIVED.fullmatch(name)
    if archived is None and _DISPOSED.fullmatch(name) is None:
        return None
    try:
        h = _header(fd, name, where)
    except BoundsError:
        if archived is not None:
            raise
        # A file journald set aside as damaged: its name carries when it did that,
        # after its last entry, so it is judged by that time.
        when = int(_DISPOSED.fullmatch(name)["when"], 16)
        return _Header(-1, 1, when, when, os.stat(name, dir_fd=fd, follow_symlinks=False))
    if archived is not None:
        if h.state != _STATE_ARCHIVED:
            raise BoundsError(f"{where / name} is named as archived but its header says "
                              f"state {h.state}; left in place")
        if h.head_us != int(archived["head"], 16):
            raise BoundsError(f"{where / name}: its header's first entry does not match its "
                              f"name; left in place")
    return h
