# SPDX-License-Identifier: Apache-2.0
"""File acts shared by the sources: config files written only on change, and
closed log files removed once horizon.goes says so.

Every act is reached through a descriptor of the directory (fs_walk), opens
without following a link, and removes a file only if the name still holds
the very file that was read: a rotation that renamed something into place
meanwhile is left for the next run.
"""
from __future__ import annotations

import errno
import gzip
import os
import stat
from pathlib import Path

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, read_text_nofollow_or_none, unlink_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.log_bounds.base import BoundsError, InvalidConfig, Layout, ServiceFailed

FIRST_LINE_LIMIT = 64 * 1024


def read_config(path: Path) -> str | None:
    """A config file's text, or None when it is absent. Raises BoundsError
    for a link, a non-regular file or one that is not UTF-8."""
    try:
        return read_text_nofollow_or_none(path)
    except (OSError, UnicodeDecodeError) as e:
        raise BoundsError(f"cannot read {path}: {e}") from e


def sync_config(path: Path, text: str | None, layout: Layout, *, mode: int = 0o644,
                make_parent: bool = False) -> bool:
    """Make `path` hold `text`, or remove it when `text` is None. True when
    it changed. Written atomically; an existing file keeps its own mode and
    owner, a new one gets `mode` and the layout's owner. The parent must
    exist unless `make_parent` (then made 0755, the layout owner's)."""
    current = read_config(path)
    if current == text:
        return False
    if text is None:
        try:
            unlink_nofollow(path)
        except OSError as e:
            raise BoundsError(f"cannot remove {path}: {e}") from e
        return True
    if current is not None:
        st = os.stat(path, follow_symlinks=False)
        mode, owner = stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
    else:
        owner = layout.owner
        _parent(path, make_parent)
    try:
        atomic_write_bytes(path, text.encode("utf-8"), mode, owner, refuse_link=True)
    except OSError as e:
        raise BoundsError(f"cannot write {path}: {e}") from e
    return True


def sync_then(path: Path, text: str | None, layout: Layout, then, **kwargs) -> bool:
    """sync_config, then `then()` (the service's restart) if the file
    changed. Should that fail, the file is put back as it was and the service
    restarted on it, so it runs again and the next run retries both; the
    BoundsError raised says how that went."""
    before = read_config(path)
    if not sync_config(path, text, layout, **kwargs):
        return False
    try:
        then()
    except InvalidConfig as e:
        _put_back(path, before, layout, e, kwargs, refused=True)     # never restarted on it
        raise InvalidConfig(f"{e}; {path} was put back as it was, and nothing was "
                            f"restarted") from e
    except BoundsError as e:
        _put_back(path, before, layout, e, kwargs, refused=False)
        try:
            then()
        except BoundsError as again:
            raise ServiceFailed(f"{e}; {path} was put back as it was, and the restart on it "
                                f"failed too: {again}") from e
        raise ServiceFailed(f"{e}; {path} was put back as it was and the service restarted "
                            f"on it") from e
    return True


def _fix_advice(e: BaseException) -> str:
    cause = e.__cause__ if isinstance(e.__cause__, OSError) else e
    if isinstance(cause, OSError) and cause.errno == errno.ENOSPC:
        return "Free the space"
    if isinstance(cause, OSError) and cause.errno is not None:
        return (f"The cause is {errno.errorcode.get(cause.errno, cause.errno)} "
                f"({os.strerror(cause.errno)}): fix the permission or the immutable "
                f"attribute (lsattr) on the file or its directory")
    return "Fix the cause"


def _put_back(path: Path, before: str | None, layout: Layout, failed: BoundsError,
              kwargs: dict, *, refused: bool) -> None:
    """Restore the file after its service failed on it. Should that fail too,
    raise ServiceFailed naming both, so the run records it and the next run
    deals with the file still holding boxmunge's change (apply.unconfirmed)."""
    try:
        sync_config(path, before, layout, **kwargs)
    except BoundsError as e:
        left = (f"the configuration CrowdSec refuses is STILL in {path}, and CrowdSec was "
                f"not restarted or reloaded on it" if refused else
                f"boxmunge's change is still in {path}, and the service was not restarted "
                f"on its old configuration")
        raise ServiceFailed(f"{failed}; then {path} could not be put back as it was ({e}): "
                            f"{left}. {_fix_advice(e)}; the next run checks it again") from e


def _parent(path: Path, make: bool) -> None:
    """atomic_write_bytes would make a missing parent deploy's: make it root's here."""
    if path.parent.is_dir():
        return
    if not make:
        raise BoundsError(f"{path.parent} does not exist")
    fd = open_dir_path(path.parent.parent)
    try:
        os.mkdir(path.parent.name, 0o755, dir_fd=fd)
    except OSError as e:
        raise BoundsError(f"cannot make {path.parent}: {e}") from e
    finally:
        os.close(fd)


def remove_dir_if_empty(path: Path) -> None:
    """rmdir, beneath a descriptor of its parent; a directory that is not
    empty (or gone) is left as it is."""
    fd = open_dir(path.parent)
    if fd is None:
        return
    try:
        os.rmdir(path.name, dir_fd=fd)
    except OSError as e:
        if e.errno not in (errno.ENOTEMPTY, errno.EEXIST, errno.ENOENT):
            raise BoundsError(f"cannot remove {path}: {e}") from e
    finally:
        os.close(fd)


def open_dir(path: Path) -> int | None:
    """A descriptor of the directory, or None when it does not exist."""
    try:
        return open_dir_path(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise BoundsError(f"cannot open {path}: {e}") from e


def entries(dir_fd: int) -> list[str]:
    return sorted(os.listdir(dir_fd))


def identity(dir_fd: int, name: str) -> tuple[int, int] | None:
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    return st.st_dev, st.st_ino


def ident_of(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def find_ident(dir_fd: int, ident: tuple[int, int], *, prefer: str) -> str | None:
    """The name in the directory that holds the file `ident`, trying `prefer` first."""
    if identity(dir_fd, prefer) == ident:
        return prefer
    return next((n for n in entries(dir_fd) if identity(dir_fd, n) == ident), None)


def hold(where: Path, name: str, ident: tuple[int, int]) -> int | None:
    """A read-only descriptor of the file `ident` at `name`, or None when the
    name no longer holds it."""
    fd = open_dir(where)
    if fd is None:
        return None
    try:
        try:
            held = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=fd)
        except FileNotFoundError:
            return None
        except OSError as e:
            raise BoundsError(f"cannot open {where / name}: {e}") from e
        if ident_of(os.fstat(held)) != ident:
            os.close(held)
            return None
        return held
    finally:
        os.close(fd)


def match_owner_mode(path: Path, like: os.stat_result) -> None:
    """Give the file at `path` (if any) the owner and mode `like` had."""
    fd = open_dir(path.parent)
    if fd is None:
        return
    try:
        try:
            f = open_regular_nofollow(Path(path.name), os.O_RDONLY, dir_fd=fd)
        except FileNotFoundError:
            return
        except OSError as e:
            raise BoundsError(f"cannot open {path} to restore its mode: {e}") from e
        try:
            st = os.fstat(f)
            if (st.st_uid, st.st_gid) != (like.st_uid, like.st_gid):
                os.fchown(f, like.st_uid, like.st_gid)
            if stat.S_IMODE(st.st_mode) != stat.S_IMODE(like.st_mode):
                os.fchmod(f, stat.S_IMODE(like.st_mode))
        except OSError as e:
            raise BoundsError(f"cannot give {path} back its owner and mode: {e}") from e
        finally:
            os.close(f)
    finally:
        os.close(fd)


def read_head(dir_fd: int, name: str, where: Path, size: int) -> tuple[bytes, os.stat_result]:
    """The first `size` bytes of a regular file and its stat. A name ending
    .gz is decompressed. Raises BoundsError."""
    try:
        fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=dir_fd)
    except OSError as e:
        raise BoundsError(f"cannot open {where / name}: {e}") from e
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        try:
            if name.endswith(".gz"):
                with gzip.GzipFile(fileobj=f, mode="rb") as z:
                    data = z.read(size)
            else:
                data = f.read(size)
        except (OSError, EOFError) as e:
            raise BoundsError(f"cannot read {where / name}: {e}") from e
    return data, st


def first_line(dir_fd: int, name: str, where: Path) -> tuple[str, os.stat_result]:
    """The file's first line ('' for an empty file) and its stat."""
    data, st = read_head(dir_fd, name, where, FIRST_LINE_LIMIT)
    return data.split(b"\n", 1)[0].decode("utf-8", errors="replace"), st


def remove_same(dir_fd: int, name: str, ident: tuple[int, int], where: Path) -> bool:
    """Unlink `name` if it still names the file read as `ident`. False when
    it no longer does (renamed meanwhile): left for the next run."""
    if identity(dir_fd, name) != ident:
        return False
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        return False
    except OSError as e:
        raise BoundsError(f"cannot remove {where / name}: {e}") from e
    return True


def rename_away(dir_fd: int, name: str, target: str, where: Path) -> None:
    """Rename an active log aside, never over an existing file."""
    if identity(dir_fd, target) is not None:
        raise BoundsError(f"{where / target} exists already; refusing to rotate "
                          f"{where / name} onto it")
    try:
        os.rename(name, target, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            raise BoundsError(f"{where / name} vanished while it was rotated") from e
        raise BoundsError(f"cannot rename {where / name} to {target}: {e}") from e
