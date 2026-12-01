# SPDX-License-Identifier: Apache-2.0
"""state/container-updates/, reached without following a link.

The directory is deploy's (project-delete removes a project's record
there), in state/, which is deploy's too: deploy can swap either for a
link. Root's nightly container-update therefore never reaches it by path.
It opens the directory once, refusing a link (open_dir_beneath), and
reads and writes every record relative to that descriptor. A link in place
of the directory or a record is refused, loudly. The run lock is not here:
it is root's alone, in upgrade-root/ (lock_file.open_root_lock).
"""
from __future__ import annotations

import errno
import os
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge import fs_nofollow
from boxmunge.fs_nofollow import atomic_write_beneath, mkdir_p_deploy, read_text_nofollow
from boxmunge.fs_walk import open_dir_beneath

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


class StateDirError(OSError):
    """state/container-updates is not what container-update made."""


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
