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
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.fs_nofollow import copy_entry_nofollow, open_dir_path, parent_and_name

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
    if sys.version_info < (3, 12):
        # 3.11's descriptor-relative rmtree opens each subdirectory without
        # O_NONBLOCK, so a FIFO swapped in for one would hang root. Fail closed.
        raise OSError(errno.ENOTSUP, f"removing {path} needs Python 3.12 or later (this "
                      f"is {sys.version.split()[0]}): its rmtree can block on a FIFO "
                      f"swapped in mid-removal. Upgrade the Python boxmunge runs on")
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


def mkstemp_beneath(directory: Path, *, prefix: str = "", suffix: str = "",
                    mode: int = 0o600) -> tuple[int, Path]:
    """tempfile.mkstemp in ``directory``, the directory reached by
    open_dir_path and the file made beneath it with O_EXCL|O_NOFOLLOW: a
    link swapped in for any directory on the way, or planted at the name,
    is refused. Returns (an open read-write descriptor, its path)."""
    dir_fd = open_dir_path(directory)
    try:
        for _ in range(100):
            name = f"{prefix}{os.urandom(6).hex()}{suffix}"
            try:
                fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                             | os.O_CLOEXEC, mode, dir_fd=dir_fd)
            except FileExistsError:
                continue
            return fd, directory / name
        raise FileExistsError(errno.EEXIST, f"no free temporary name in {directory}")
    finally:
        os.close(dir_fd)


@contextmanager
def working_in(directory: Path) -> Iterator[None]:
    """Make ``directory`` (reached by open_dir_path) the working directory for
    the block, then go back: for a library that only takes a path (tarfile's
    extractall), given "." so every name it makes is beneath the directory
    opened, whatever is swapped in for a directory above it meanwhile. It
    changes the process's working directory, so only for single-threaded
    callers (the CLI's commands)."""
    target = open_dir_path(directory)
    back = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fchdir(target)
        try:
            yield
        finally:
            os.fchdir(back)
    finally:
        os.close(back)
        os.close(target)


def mkdir_nofollow(path: Path, mode: int = 0o777) -> None:
    """mkdir(2) of the name, beneath its directory's descriptor: exclusive
    (FileExistsError when anything, a link included, holds the name). Owned
    by the caller, as Path.mkdir leaves it. Raises OSError."""
    with beneath(path) as (fd, name):
        try:
            os.mkdir(name, mode, dir_fd=fd)
        except OSError as e:
            raise _named(e, path) from e


def symlink_nofollow(target: str | Path, path: Path) -> None:
    """symlink(2): make ``path`` a link to ``target``, the name made beneath
    its directory's descriptor (never replacing anything). Raises OSError."""
    with beneath(path) as (fd, name):
        try:
            os.symlink(target, name, dir_fd=fd)
        except OSError as e:
            raise _named(e, path) from e


def link_nofollow(src: Path, dest: Path) -> None:
    """link(2) of the name ``src`` to ``dest`` (never replacing anything; a
    link at src is linked, not followed), each reached through its
    directory's descriptor. Syncs nothing. Raises OSError (FileExistsError
    when dest is taken)."""
    with beneath(src) as (src_fd, src_name), beneath(dest) as (dest_fd, dest_name):
        try:
            os.link(src_name, dest_name, src_dir_fd=src_fd, dst_dir_fd=dest_fd,
                    follow_symlinks=False)
        except OSError as e:
            raise OSError(e.errno, f"cannot link {src} to {dest}: {e.strerror}") from e


def copytree_nofollow(src: Path, dest: Path) -> None:
    """Copy the directory ``src`` to ``dest``, which must not exist, through
    descriptors on both sides (fs_nofollow.copy_entry_nofollow for each
    entry): no link is followed, and a name planted in dest is refused."""
    with beneath(src) as (parent_fd, name):
        src_fd = open_dir_beneath_nofollow(parent_fd, name, src)
    try:
        with beneath(dest) as (parent_fd, name):
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            dest_fd = open_dir_beneath_nofollow(parent_fd, name, dest)
        try:
            for entry in sorted(os.listdir(src_fd)):
                copy_entry_nofollow(src_fd, entry, dest_fd)
            os.fchmod(dest_fd, stat.S_IMODE(os.fstat(src_fd).st_mode) & 0o1777)
        finally:
            os.close(dest_fd)
    finally:
        os.close(src_fd)


def open_dir_beneath_nofollow(dir_fd: int, name: str, path: Path) -> int:
    """A descriptor of the directory ``name`` in ``dir_fd``; a link refused."""
    try:
        return os.open(name, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        raise _named(e, path) from e
