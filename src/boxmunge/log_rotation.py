# SPDX-License-Identifier: Apache-2.0
"""Process-safe daily rotation of the operational log, and finding its files.

Root processes (timers, the upgrade shim) and deploy processes (the shell,
long-lived MCP sessions) all append to logs/boxmunge.log. When each process
owned a TimedRotatingFileHandler they rotated independently: one renamed the
file while the others kept appending to the renamed archive, so new events
vanished from every query of the active file.

Here every write and every rotation happens under one flock on
``logs/.boxmunge.log.lock`` (0660, deploy group). The active file holds one UTC day, the day of its first entry: a
write stamped with a later day first renames it to ``boxmunge.log.<that day>``
(the name TimedRotatingFileHandler used, so its archives keep counting).
The day comes from the entries rather than the file's mtime, which is the
time of the write and can fall after midnight for an entry stamped before it.
A writer whose open file was renamed away notices the inode change and
reopens before writing (WatchedFileHandler semantics), still under the lock,
so no line can land in an archive after it was rotated.
"""

from __future__ import annotations

import fcntl
import errno
import grp
import json
import logging
import logging.handlers
import os
import re
import shutil
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from boxmunge.fs_tree import rename_nofollow
from boxmunge.lock_file import LockFile
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow

ARCHIVE_DAYS = 90


def archive_path(active: Path, day: date) -> Path:
    return active.with_name(f"{active.name}.{day.isoformat()}")


def _archives(active: Path) -> list[tuple[date, Path]]:
    """Archives of ``active``, oldest first. logs/ is deploy-writable: a name
    that only looks like an archive (2026-02-30) is skipped, never raised on."""
    pattern = re.compile(rf"{re.escape(active.name)}\.(\d{{4}}-\d{{2}}-\d{{2}})")
    found = []
    for p in active.parent.iterdir():
        m = pattern.fullmatch(p.name)
        if m:
            try:
                found.append((date.fromisoformat(m.group(1)), p))
            except ValueError:
                continue
    return sorted(found)


def log_files(active: Path, since: datetime | None = None) -> list[Path]:
    """The log files that can hold entries at or after ``since``, oldest first.

    Without ``since``, every archive and the active file. An archive named for
    day D holds entries from D; archives written by the old per-process
    handler were named by local date, so one extra day is read to cover a box
    not running in UTC. Callers still filter entries by timestamp.
    """
    if not active.parent.exists():
        return []
    files = [
        p for day, p in _archives(active)
        if since is None or day >= since.date() - timedelta(days=1)
    ]
    if os.path.lexists(active):  # a link to nothing is read, and refused, not skipped
        files.append(active)
    return files


_LOCK_WAIT_SECONDS = 5.0


def _lock_path(active: Path) -> Path:
    return active.with_name(f".{active.name}.lock")


def _share_lock(fd: int, _path: Path) -> None:
    """The rotation lock is readable only by its owner and the deploy group.

    The logs dir and the log itself are world-readable, and flock needs only
    a read-only descriptor, so locking either would let any local user stall
    every boxmunge write. Not lock_file.share_with_deploy: its best-effort
    chown logs a warning on failure, which would re-enter this handler.
    """
    try:
        st = os.fstat(fd)
        try:
            deploy_gid = grp.getgrnam("deploy").gr_gid
        except KeyError:
            deploy_gid = st.st_gid  # dev/test box without a deploy group
        if st.st_gid != deploy_gid:
            os.fchown(fd, -1, deploy_gid)
        if st.st_mode & 0o777 != 0o660:
            os.fchmod(fd, 0o660)
    except OSError:
        # Not the owner (deploy opening root's lock): root set it up.
        pass


@contextmanager
def _rotation_locked(active: Path) -> Iterator[None]:
    """Exclusive lock for one write, waited for a bounded time.

    Logging must never hang its caller (a timer, the upgrade shim): if the
    lock stays held, the entry is reported as lost instead.
    """
    path = _lock_path(active)
    with LockFile(path, create_dir=False, setup=_share_lock) as lock:
        deadline = time.monotonic() + _LOCK_WAIT_SECONDS
        while not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"{path} has been held for over {_LOCK_WAIT_SECONDS:.0f}s, so "
                    f"this log entry was not written; `fuser -v {path}` shows "
                    "the holder"
                )
            time.sleep(0.01)
        yield


def first_entry_day(active: Path) -> date | None:
    """UTC day of the file's first entry, or None while it is empty."""
    with os.fdopen(open_regular_nofollow(active, os.O_RDONLY), "rb") as f:
        line = f.readline()
    if not line:
        return None  # zero length: the record about to be written starts it
    try:
        return date.fromisoformat(json.loads(line)["ts"][:10])
    except (ValueError, KeyError, TypeError) as e:
        raise ValueError(
            f"{active}: the first line is not a boxmunge log entry ({e}), so "
            "its day is unknown and it cannot be rotated. Move the file aside; "
            "logging resumes in a fresh file."
        ) from e


def _move_aside(active: Path, day: date) -> None:
    """Move the active file to its day's archive. Caller holds the lock."""
    target = archive_path(active, day)
    if os.path.lexists(target):
        # An old-version process still running across an upgrade, a crash
        # between copy and unlink, or a late entry stamped for that day that
        # started a fresh active file can all leave the archive in place.
        # Merge rather than overwrite it. Checked first: the copy needs only
        # file permission, the unlink needs the directory, and a copy whose
        # unlink then failed would be repeated by every later write.
        if not os.access(active.parent, os.W_OK | os.X_OK):
            raise PermissionError(errno.EACCES, f"cannot merge {active} into {target}: "
                                  f"no write access to {active.parent}")
        src = os.fdopen(open_regular_nofollow(active, os.O_RDONLY), "rb")
        with src, os.fdopen(open_regular_nofollow(target, os.O_WRONLY | os.O_APPEND), "ab") as dst:
            shutil.copyfileobj(src, dst)
        unlink_nofollow(active)
    else:
        rename_nofollow(active, target)


def _prune(active: Path, keep: int) -> None:
    for _, old in _archives(active)[:-keep]:
        unlink_nofollow(old)


class SharedLogFileHandler(logging.handlers.WatchedFileHandler):
    """Append-only log handler, safe across processes and users.

    The file is shared between root and the deploy group: each new file is
    chgrp'd to deploy and chmod'd 0o664 so writers in either context can
    append, whichever created it.
    """

    def __init__(self, path: Path, keep: int = ARCHIVE_DAYS) -> None:
        self.keep = keep
        self._warned_non_owner = False
        # Opened on first write, inside emit's error handling: a log file
        # that cannot be opened safely must be reported, not crash the command.
        super().__init__(path, encoding="utf-8", delay=True)

    def _open(self):  # type: ignore[override]
        # The logs dir is deploy-writable and root writes here too: never
        # follow a planted symlink or hard link, and set group and mode on
        # the descriptor rather than the name.
        fd = open_regular_nofollow(Path(self.baseFilename),
                                   os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o664)
        try:
            # Best-effort: a caller that is neither the owner nor root cannot
            # change these, and the file is already open and writable for it.
            try:
                os.fchown(fd, -1, grp.getgrnam("deploy").gr_gid)
            except (KeyError, OSError):
                pass
            try:
                os.fchmod(fd, 0o664)
            except OSError:
                pass
            return os.fdopen(fd, "a", encoding=self.encoding, errors=self.errors)
        except BaseException:
            os.close(fd)
            raise

    def _rotate_if_due(self, active: Path, record_day: date) -> None:
        # Read on every write, not cached per inode: an unlinked file's inode
        # can be reused by the next active file. Writes are infrequent.
        try:
            day = first_entry_day(active)
        except FileNotFoundError:
            return
        if day is None or day >= record_day:
            return
        try:
            _move_aside(active, day)
        except PermissionError as e:
            if e.errno not in (errno.EACCES, errno.EPERM):
                raise
            # Not the logs/ owner or root: rotation is skipped and the entry
            # is still appended to the day-D file. The next owner-run
            # rotation archives it under day D, so retention may judge it
            # early (by the days this account wrote alone), never late, and
            # a hold covers it. Said once per process.
            if not self._warned_non_owner:
                self._warned_non_owner = True
                print(f"boxmunge: could not rotate {active} (permission denied); "
                      "entries are still being written; run as deploy or root "
                      "to rotate", file=sys.stderr)
            return
        _prune(active, self.keep)

    def emit(self, record: logging.LogRecord) -> None:
        active = Path(self.baseFilename)
        record_day = datetime.fromtimestamp(record.created, timezone.utc).date()
        try:
            with _rotation_locked(active):
                self._rotate_if_due(active, record_day)
                if self.stream is None:
                    self.stream = self._open()
                    self._statstream()
                super().emit(record)  # reopens first if the inode changed
        except Exception:
            self.handleError(record)
