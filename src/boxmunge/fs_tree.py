# SPDX-License-Identifier: Apache-2.0
"""Removing, renaming and syncing names in directories deploy can write.

Every call reaches the name's directory by fs_nofollow.open_dir_path (no
link deploy swapped in for a directory on the way is followed) and acts
relative to that descriptor: unlinkat, renameat, a descriptor-relative
rmtree that never follows a link (shutil's, which Python implements with
directory descriptors where the platform allows; refused elsewhere). A
link at the name itself is removed or renamed, never followed.
"""
from __future__ import annotations

import errno
import os
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.fs_nofollow import parent_and_name

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


@contextmanager
def beneath(path: Path) -> Iterator[tuple[int, str]]:
    """(a descriptor of ``path``'s directory, the name in it), for the block."""
    fd, name = parent_and_name(path)
    try:
        yield fd, name
    finally:
        os.close(fd)


def _named(e: OSError, path: Path) -> OSError:
    return OSError(e.errno, e.strerror, str(path))


def lstat_beneath(dir_fd: int, name: str) -> os.stat_result | None:
    """The entry's own stat (a link's, not its target's), or None if absent."""
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None


def rmtree_beneath(dir_fd: int, name: str, path: Path) -> None:
    """Remove the directory ``name`` in ``dir_fd`` and everything in it,
    through directory descriptors only (no link in the tree is followed).
    A link or a file at the name is refused: it is not the directory."""
    if not shutil.rmtree.avoids_symlink_attacks:
        raise OSError(errno.ENOTSUP, f"this platform's rmtree can follow links; refusing "
                      f"to remove {path}")
    st = lstat_beneath(dir_fd, name)
    if st is None:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"{path} is not a directory (a link?); refusing to "
                      f"remove it as one")
    shutil.rmtree(name, dir_fd=dir_fd)


def rmtree_nofollow(path: Path, *, missing_ok: bool = False) -> None:
    """rmtree_beneath, the directory reached by open_dir_path."""
    try:
        with beneath(path) as (fd, name):
            rmtree_beneath(fd, name, path)
    except FileNotFoundError:
        if not missing_ok:
            raise


def remove_nofollow(path: Path) -> None:
    """Remove whatever is at ``path``: a directory with its contents
    (rmtree_beneath), anything else (a link included) by unlinking the name.
    Nothing there is not an error."""
    try:
        with beneath(path) as (fd, name):
            st = lstat_beneath(fd, name)
            if st is None:
                return
            if stat.S_ISDIR(st.st_mode):
                rmtree_beneath(fd, name, path)
            else:
                os.unlink(name, dir_fd=fd)
    except FileNotFoundError:
        return


def rmdir_nofollow(path: Path) -> None:
    """rmdir of the name, beneath its directory's descriptor. Raises OSError."""
    with beneath(path) as (fd, name):
        try:
            os.rmdir(name, dir_fd=fd)
        except OSError as e:
            raise _named(e, path) from e


def rename_nofollow(src: Path, dest: Path) -> None:
    """rename(2) of the name ``src`` to ``dest`` (replacing a file there),
    each reached through its directory's descriptor. Raises OSError."""
    with beneath(src) as (src_fd, src_name), beneath(dest) as (dest_fd, dest_name):
        try:
            os.rename(src_name, dest_name, src_dir_fd=src_fd, dst_dir_fd=dest_fd)
        except OSError as e:
            raise OSError(e.errno, f"cannot rename {src} to {dest}: {e.strerror}") from e


def open_dir_beneath_nofollow(dir_fd: int, name: str, path: Path) -> int:
    """A descriptor of the directory ``name`` in ``dir_fd``; a link refused."""
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        raise _named(e, path) from e
