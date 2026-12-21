# SPDX-License-Identifier: Apache-2.0
"""A root-only directory chain, worked on through directory descriptors.

Every name is opened beneath a descriptor without following links, every
directory boxmunge makes here is 0700 and checked to be this user's and
closed to everyone else on every open, and every write is a temp file,
fsync, rename and directory fsync. Used for the identity backup store and
for the identity service's own directories (export, data, journal), which
the service's remapped uids can write: names there are untrusted, so the
same discipline holds.
"""
from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.fs_walk import open_dir_path

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class RootDirError(Exception):
    """A directory or file here is not what this module wrote: (message with the fix)."""


def check_name(name: object) -> str:
    """One path component: never empty, ".", "..", or holding "/" or NUL."""
    if not isinstance(name, str) or name in ("", ".", "..") or "/" in name or "\0" in name:
        raise RootDirError(f"{name!r} is not a file or directory name (empty, '.', '..', or holding '/' or "
                           f"NUL), so it was refused. It came from a record this release didn't write: "
                           f"remove that record, or put back the copy from the off-box store.")
    return name


class RootDir:
    """`base/parts...`; `base` must exist, the parts are made 0700 on demand.

    `private=False` is for the identity service's directories: they belong to
    its remapped uids, so only their type is checked, never their owner.
    """

    def __init__(self, base: Path, *parts: str, private: bool = True):
        self.base, self.parts, self.private = base, tuple(check_name(p) for p in parts), private

    @property
    def path(self) -> Path:
        return self.base.joinpath(*self.parts)

    def child(self, *more: str) -> RootDir:
        return RootDir(self.base, *self.parts, *more, private=self.private)

    @contextmanager
    def fd(self, *, create: bool = False) -> Iterator[int]:
        fd = open_dir_path(self.base)
        try:
            for part in self.parts:
                if create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
                self._check_dir(fd)
            yield fd
        finally:
            os.close(fd)

    def _check_dir(self, fd: int) -> None:
        st = os.fstat(fd)
        if self.private and (st.st_uid != os.geteuid() or st.st_mode & 0o077):
            raise RootDirError(f"{self.path} must be root's with mode 0700 (found uid {st.st_uid}, mode "
                               f"{stat.S_IMODE(st.st_mode):04o}). Run: sudo chown root:root {self.path} && "
                               f"sudo chmod 0700 {self.path}")

    def exists(self) -> bool:
        try:
            with self.fd():
                return True
        except FileNotFoundError:
            return False

    def names(self) -> list[str]:
        """The regular files here, sorted; [] when the directory doesn't exist."""
        try:
            with self.fd() as fd:
                return sorted(n for n in os.listdir(fd)
                              if stat.S_ISREG(os.stat(n, dir_fd=fd, follow_symlinks=False).st_mode))
        except FileNotFoundError:
            return []

    def has(self, name: str) -> bool:
        return check_name(name) in self.names()

    def open_read(self, name: str) -> int:
        """A descriptor of the regular file `name` (one link, never followed). The caller closes it."""
        check_name(name)
        with self.fd() as dir_fd:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            os.close(fd)
            raise RootDirError(f"{self.path / name} is not a plain file with one link; something replaced "
                               f"it. Find out what before the next run.")
        return fd

    def read(self, name: str, limit: int) -> bytes:
        fd = self.open_read(name)
        try:
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(limit + 1)
        finally:
            os.close(fd)
        if len(data) > limit:
            raise RootDirError(f"{self.path / name} is larger than {limit} bytes, so it is not one this "
                               f"release wrote.")
        return data

    @contextmanager
    def new_file(self, name: str, *, replace: bool, mode: int = 0o600,
                 owner: tuple[int, int] | None = None) -> Iterator[int]:
        """Yield the descriptor of a fresh temp file; on a clean exit it is
        fsynced and renamed to `name` (replacing an older one only when
        `replace`), then the directory is fsynced. On any error the temp is
        removed and `name` is untouched."""
        from boxmunge.fs_walk import rename_noreplace
        check_name(name)
        with self.fd(create=self.private) as dir_fd:
            tmp = f".{name}.{os.urandom(6).hex()}.tmp"
            fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode,
                         dir_fd=dir_fd)
            try:
                try:
                    if owner is not None:
                        os.fchown(fd, *owner)
                    os.fchmod(fd, mode)
                    yield fd
                    os.fsync(fd)
                finally:
                    os.close(fd)
                if replace:
                    os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                else:
                    rename_noreplace(dir_fd, tmp, name)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                raise
            os.fsync(dir_fd)

    def write(self, name: str, data: bytes, *, replace: bool = True) -> None:
        with self.new_file(name, replace=replace) as fd:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]

    def remove_name(self, name: str, *, missing_ok: bool = False) -> None:
        check_name(name)
        with self.fd() as dir_fd:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except FileNotFoundError:
                if not missing_ok:
                    raise
            os.fsync(dir_fd)

    def owner(self) -> tuple[int, int]:
        """(uid, gid) of the directory itself: what a file placed here takes."""
        with self.fd() as fd:
            st = os.fstat(fd)
            return st.st_uid, st.st_gid
