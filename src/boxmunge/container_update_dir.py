# SPDX-License-Identifier: Apache-2.0
"""state/container-updates/, reached without following a link.

The directory is deploy's (project-delete removes a project's record
there), in state/, which is deploy's too: deploy can swap either for a
link. Root's nightly container-update therefore never reaches it by path.
It opens the directory once, refusing a link (open_dir_beneath), and
takes its run lock, reads and writes every record relative to that
descriptor. A link in place of the directory, the lock or a record is
refused, loudly.
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge import fs_nofollow
from boxmunge.fs_nofollow import (
    atomic_write_beneath, mkdir_p_deploy, open_dir_beneath, open_regular_nofollow,
    read_text_nofollow,
)

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

LOCK_NAME = ".lock"


class StateDirError(OSError):
    """state/container-updates (or its lock) is not what container-update made."""


def open_state_dir(paths: BoxPaths, *, create: bool) -> int | None:
    """A descriptor of state/container-updates, made first (as deploy's) when
    `create`; None when it is missing and not `create`. Raises
    StateDirError for a link or a non-directory in its place."""
    where = paths.container_update_state
    if create:
        mkdir_p_deploy(where)
    try:
        return open_dir_beneath(paths.state, [where.name])
    except FileNotFoundError:
        if create:
            raise
        return None
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise StateDirError(
                e.errno, f"{where} is a link or not a directory; refusing to use it as "
                f"root. Remove it (sudo rm {where}); the next container-update makes it "
                f"again") from e
        raise


def read_record(paths: BoxPaths, name: str) -> str | None:
    """The text of `name` in the directory, or None when it (or the directory)
    is missing. Raises OSError (StateDirError, NotPlainFileError for a link,
    or past fs_nofollow.READ_LIMIT_BYTES) or UnicodeDecodeError."""
    dir_fd = open_state_dir(paths, create=False)
    if dir_fd is None:
        return None
    try:
        # The cap read at call time, as the module holds it.
        return read_text_nofollow(Path(name), dir_fd=dir_fd,
                                  limit=fs_nofollow.READ_LIMIT_BYTES)
    except FileNotFoundError:
        return None
    finally:
        os.close(dir_fd)


def write_record(paths: BoxPaths, name: str, text: str) -> None:
    """Replace `name` in the directory atomically (fs_nofollow.atomic_write_beneath)."""
    dir_fd = open_state_dir(paths, create=True)
    assert dir_fd is not None
    try:
        atomic_write_beneath(dir_fd, name, text.encode("utf-8"),
                             where=paths.container_update_state)
    finally:
        os.close(dir_fd)


def open_run_lock(dir_fd: int) -> int:
    """Open (making it if missing) the run lock in the open directory. A link
    there is refused (NotPlainFileError)."""
    return open_regular_nofollow(Path(LOCK_NAME), os.O_WRONLY | os.O_CREAT, 0o644,
                                 dir_fd=dir_fd)


def check_run_lock(dir_fd: int, lock_fd: int, paths: BoxPaths) -> None:
    """After the flock: the name still is the file locked. A lock file swapped
    between the open and the flock would let a second run lock another inode
    beside this one. Raises StateDirError."""
    held = os.fstat(lock_fd)
    try:
        named = os.stat(LOCK_NAME, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        named = None
    if named is None or (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino):
        raise StateDirError(
            errno.ESTALE, f"{paths.container_update_lock} was replaced or removed while "
            f"container-update took it; nothing was updated. Something other than "
            f"container-update changed it: check state/container-updates, then run "
            f"container-update again")
