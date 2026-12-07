# SPDX-License-Identifier: Apache-2.0
"""journald: a drop-in with an age backstop and daily files, and the daily vacuum.

The drop-in keeps journald's own size caps and adds MaxFileSec=1day (a file
spans at most a day) and MaxRetentionSec=<max_age> (journald's own backstop,
should the timer stop). journald is restarted only when the drop-in changes.

The enforcer is the run itself. `journalctl --vacuum-time` judges a file by
its newest entry, so a file spanning weeks (any written before the setting)
would keep weeks-old entries; instead each run rotates when an active file's
first entry is over a day old (horizon.rotate_before), then removes each
archived file whose first entry is older than the cutoff. A file's first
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
from pathlib import Path

from boxmunge.log_bounds import files
from boxmunge.log_bounds.base import MARK, BoundsError, Layout, Report
from boxmunge.log_bounds.horizon import Horizon

SOURCE = "journal"
UNIT = "systemd-journald"
_SIGNATURE = b"LPKSHHRH"
_HEADER = 200            # through tail_entry_realtime
_STATE_ARCHIVED = 2
_ARCHIVED = re.compile(r".+@[0-9a-f]{32}-[0-9a-f]{16}-(?P<head>[0-9a-f]{16})\.journal")
_DISPOSED = re.compile(r".+@[0-9a-f]{16}-[0-9a-f]{16}\.journal~")
_ACTIVE = re.compile(r"[^@]+\.journal")


def render(horizon: Horizon | None) -> str | None:
    if horizon is None:
        return None
    return (f"{MARK}\n"
            f"# Age bounds; journald's size caps are unchanged. The daily run removes\n"
            f"# archived files whose first entry is past max_age minus one day.\n"
            f"[Journal]\n"
            f"MaxRetentionSec={horizon.days}day\n"
            f"MaxFileSec=1day\n")


def apply(layout: Layout, host, horizon: Horizon | None, report: Report) -> None:
    path = layout.journald_dropin
    current = files.read_config(path)
    if current is not None and not current.startswith(MARK + "\n"):
        raise BoundsError(f"{path} exists without boxmunge's first line, so it is someone "
                          f"else's; boxmunge will not replace or remove it. Move it aside "
                          f"(its settings into another drop-in), then run "
                          f"`sudo boxmunge-server _retention-apply`")
    if files.sync_then(path, render(horizon), layout, lambda: host.restart(UNIT),
                       make_parent=True):
        report.did(SOURCE, f"{'wrote' if horizon else 'removed'} {path}; restarted {UNIT}")
    if horizon is None:
        return
    dirs = _journal_dirs(layout)
    if not dirs:
        raise BoundsError(f"no journal directory found ({', '.join(map(str, layout.journal_dirs))})")
    try:
        _vacuum(dirs, host, horizon, report)
    finally:
        for fd, _ in dirs:
            os.close(fd)


def _journal_dirs(layout: Layout) -> list[tuple[int, Path]]:
    """Each machine (and namespace) directory under the journal roots."""
    found: list[tuple[int, Path]] = []
    for top in layout.journal_dirs:
        fd = files.open_dir(top)
        if fd is None:
            continue
        try:
            for name in files.entries(fd):
                if stat.S_ISDIR(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    found.append((files.open_dir(top / name), top / name))
        finally:
            os.close(fd)
    return found


def _header(dir_fd: int, name: str, where: Path) -> tuple[int, int, int, tuple[int, int]]:
    """(state, entries, first entry in microseconds, identity)."""
    data, ident = files.read_head(dir_fd, name, where, _HEADER)
    if len(data) < _HEADER or data[:8] != _SIGNATURE:
        raise BoundsError(f"{where / name} has no journal header; left in place")
    entries, = struct.unpack_from("<Q", data, 152)
    head, = struct.unpack_from("<Q", data, 184)
    return data[16], entries, head, ident


def _vacuum(dirs: list[tuple[int, Path]], host, horizon: Horizon, report: Report) -> None:
    if _needs_rotation(dirs, horizon.rotate_before * 1_000_000):
        host.journal_rotate()
        report.did(SOURCE, "rotated the active files")
    removed, problems = 0, []
    for fd, where in dirs:
        for name in files.entries(fd):
            try:
                removed += _maybe_remove(fd, name, where, horizon.cutoff * 1_000_000)
            except BoundsError as e:
                problems.append(str(e))
    if removed:
        report.did(SOURCE, f"removed {removed} archived file(s) holding entries older than "
                           f"{horizon.days - 1} day(s)")
    if problems:
        raise BoundsError("; ".join(problems))


def _needs_rotation(dirs: list[tuple[int, Path]], before_us: float) -> bool:
    for fd, where in dirs:
        for name in files.entries(fd):
            if _ACTIVE.fullmatch(name):
                _state, entries, head, _id = _header(fd, name, where)
                if entries and head < before_us:
                    return True
    return False


def _maybe_remove(fd: int, name: str, where: Path, cutoff_us: float) -> int:
    archived = _ARCHIVED.fullmatch(name)
    if archived is None and _DISPOSED.fullmatch(name) is None:
        return 0
    state, entries, head, ident = _header(fd, name, where)
    if archived is not None:
        if state != _STATE_ARCHIVED:
            raise BoundsError(f"{where / name} is named as archived but its header says "
                              f"state {state}; left in place")
        if head != int(archived["head"], 16):
            raise BoundsError(f"{where / name}: its header's first entry does not match its "
                              f"name; left in place")
    if not entries or head >= cutoff_us:
        return 0
    return int(files.remove_same(fd, name, ident, where))
