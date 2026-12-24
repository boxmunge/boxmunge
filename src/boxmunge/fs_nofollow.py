# SPDX-License-Identifier: Apache-2.0
"""Root's file operations in directories the deploy user can write.

Whoever can write a directory can swap any name in it for a symlink, a
hard link or a FIFO between root's check and root's use. These helpers
never reach a file through such a name: opens refuse links and anything
but a plain regular file without blocking, chmod and chown act on the
entry itself, and tree walks go through directory descriptors. They also
hand what root creates there to deploy, best-effort.
"""

import errno
import fcntl
import logging
import os
import stat
import sys
from pathlib import Path

from boxmunge import fs_walk
from boxmunge.fs_walk import _DIR_FLAGS, _named, open_dir_beneath, open_dir_path, parent_and_name


class NotPlainFileError(OSError):
    """open_regular_nofollow refused the name: a link, a FIFO or socket, or
    a file with another hard link. Something put it there; it is not a
    failure to read a real file."""


def open_regular_nofollow(path: Path, flags: int, mode: int = 0o600, *,
                          dir_fd: int | None = None, links: int = 1) -> int:
    """os.open that refuses a symlink, a non-regular file or an extra hard link.

    For root opening a name in a directory the deploy user can write: a
    planted symlink (or a hard link to another file) would otherwise make
    root read, write, chmod or chown a file outside it. It opens O_NONBLOCK,
    so a planted FIFO is refused at once instead of blocking the open; the
    flag is cleared once the file is known to be regular, so callers get an
    ordinary blocking descriptor.

    Without ``dir_fd``, the file's directory is reached by open_dir_path, so
    a link swapped in for any directory on the way is refused as well; with
    it, ``path`` is opened relative to that directory.

    ``links`` is the exact link count required: 1, unless the caller has
    already established, under a lock, which names the file's other links
    are (a job record mid-move is in queue/ and jobs/ at once).
    """
    if dir_fd is not None:
        return _open_regular(str(path), flags, mode, dir_fd, links, path)
    parent, name = parent_and_name(path)
    try:
        return _open_regular(name, flags, mode, parent, links, path)
    finally:
        os.close(parent)


_REPLACED_RETRIES = 3


def _open_regular(name: str, flags: int, mode: int, dir_fd: int, links: int,
                  path: Path) -> int:
    for _ in range(_REPLACED_RETRIES):
        fd = _open_checked(name, flags, mode, dir_fd, links, path)
        if fd is not None:
            return fd
    raise OSError(errno.EAGAIN, f"{path} was replaced or removed {_REPLACED_RETRIES} times "
                  "while being opened; try again")


def _open_checked(name: str, flags: int, mode: int, dir_fd: int, links: int,
                  path: Path) -> int | None:
    """One open and its checks; None when the file was unlinked after the
    open (a writer's atomic replace landed in between: st_nlink 0 on a
    regular file is not tampering, and the descriptor is the old inode, so
    the caller opens the name again)."""
    try:
        fd = _openat(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, mode, dir_fd)
    except OSError as e:
        # ENXIO: a write-only open of a FIFO (or socket) nobody reads.
        for code, what in ((errno.ELOOP, "a symlink"), (errno.ENXIO, "a FIFO or socket")):
            if e.errno == code:
                raise NotPlainFileError(code, f"{path} is {what}, not a plain regular "
                                        "file; refusing to use it. Remove it so it can be recreated.") from e
        raise _named(e, path) from e
    st = os.fstat(fd)
    if stat.S_ISREG(st.st_mode) and st.st_nlink == 0:
        os.close(fd)
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != links:
        os.close(fd)
        raise NotPlainFileError(
            f"{path} is not a plain regular file (mode {oct(st.st_mode)}, "
            f"{st.st_nlink} links); refusing to use it. Remove it so it can be recreated."
        )
    fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
    return fd


def _openat(name: str, flags: int, mode: int, dir_fd: int) -> int:
    """os.open beneath ``dir_fd``. A workaround for a macOS (XNU) kernel bug:
    openat(2) with O_CREAT and no O_EXCL fails ENOENT, in a directory that
    still exists, when another thread creates the same name at that moment
    (two threads opening one lock file); at once again it succeeds. So on
    macOS only, that ENOENT is retried, at most twice. It must never be
    extended to Linux (production): there ENOENT under O_CREAT means the
    directory is gone, and must surface at once."""
    tries = 3 if sys.platform == "darwin" else 1
    for attempt in range(tries):
        try:
            return os.open(name, flags, mode, dir_fd=dir_fd)
        except FileNotFoundError:
            if attempt == tries - 1 or not flags & os.O_CREAT or flags & os.O_EXCL \
                    or os.fstat(dir_fd).st_nlink == 0:
                raise
    raise AssertionError("unreachable")


def unlink_nofollow(path: Path, *, missing_ok: bool = False) -> None:
    """Remove the name ``path``, its directory reached by open_dir_path: a
    link swapped in for a directory on the way is refused, not followed, so
    root never removes a file elsewhere. A link at the name itself is removed,
    not its target. Raises OSError."""
    try:
        dir_fd, name = parent_and_name(path)
    except FileNotFoundError:
        if missing_ok:
            return
        raise
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError as e:
        if not missing_ok:
            raise _named(e, path) from e
    except OSError as e:
        raise _named(e, path) from e
    finally:
        os.close(dir_fd)


def open_resolved_nofollow(path: Path, flags: int) -> int:
    """open_regular_nofollow for a symlink-free absolute path (a realpath),
    walked from / so that no component, at any depth, is followed if it has
    been swapped for a link since the path was resolved. Raises OSError."""
    parts = Path(path).parts
    if not parts or parts[0] != "/":
        raise OSError(errno.EINVAL, f"{path} is not an absolute path")
    parent = open_dir_beneath(Path("/"), parts[1:-1])
    try:
        return open_regular_nofollow(Path(parts[-1]), flags, dir_fd=parent)
    finally:
        os.close(parent)


# Far above any state record, compose file or catalog boxmunge writes or
# reads (the KEV catalog, the largest, is a few MB), and far below what
# would make a root reader exhaust memory on a file deploy grew.
READ_LIMIT_BYTES = 64 * 1024 * 1024


def read_bytes_nofollow(path: Path, *, limit: int = READ_LIMIT_BYTES, links: int = 1,
                        dir_fd: int | None = None) -> bytes:
    """A file's bytes, read without following a link (see
    open_regular_nofollow) and refused past ``limit`` bytes. The one way
    root reads a file by name in a directory deploy can write (state/,
    a project's tree). With ``dir_fd``, ``path`` is a plain name in that
    open directory (one opened by open_dir_beneath, say); without, its
    directory is reached by open_dir_path, so a link swapped in for any
    directory on the way is refused too. Raises OSError; a missing file (or
    directory) raises FileNotFoundError, as Path.read_bytes does."""
    if dir_fd is not None and (path.is_absolute() or len(path.parts) != 1):
        raise ValueError(f"{path} is not a plain name in the directory it is read beneath")
    with os.fdopen(open_regular_nofollow(path, os.O_RDONLY, links=links, dir_fd=dir_fd),
                   "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path} is larger than {limit} bytes; refusing to read it. "
                      "Remove it so it can be recreated.")
    return data


def read_text_nofollow(path: Path, *, limit: int = READ_LIMIT_BYTES, links: int = 1,
                       dir_fd: int | None = None) -> str:
    """read_bytes_nofollow, as UTF-8 text. Raises OSError or
    UnicodeDecodeError."""
    return read_bytes_nofollow(path, limit=limit, links=links, dir_fd=dir_fd).decode("utf-8")


def read_text_nofollow_or_none(path: Path, *, limit: int = READ_LIMIT_BYTES,
                               links: int = 1) -> str | None:
    """read_text_nofollow, or None when nothing is at the name: the one
    existence rule for root's readers of deploy-writable records. Anything
    there, a link whose target is gone included, is read or refused, never
    taken for "no record" (Path.exists() follows the link, so it would be).
    Absence is the no-follow open's own ENOENT, so there is no window
    between a check and the read."""
    try:
        return read_text_nofollow(path, limit=limit, links=links)
    except FileNotFoundError:
        return None


def read_bytes_following(path: Path, *, limit: int = READ_LIMIT_BYTES) -> bytes:
    """A file's bytes through any links, as Path.read_bytes reads them (a
    git project's manifest.yml links into its checkout), but never by
    opening anything other than a regular file: a FIFO, a device or a
    directory is refused from its stat, unopened, and the open is
    non-blocking and checked again, so a name swapped in between cannot
    stall the reader. Refused past ``limit`` bytes. Where a link must not be
    followed, use read_bytes_nofollow. Raises OSError (FileNotFoundError
    when nothing is there, a dangling link included)."""
    def refused(st: os.stat_result) -> OSError:
        return OSError(errno.EINVAL, f"{path} is not a regular file (mode "
                       f"{oct(st.st_mode)}); refusing to open it")
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise refused(st)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise refused(st)
        data = f.read(limit + 1)
    if len(data) > limit:
        raise OSError(errno.EFBIG, f"{path} is larger than {limit} bytes; refusing to read it")
    return data


def chmod_nofollow(path: Path, mode: int | None = None, add: int = 0) -> None:
    """chmod that refuses a symlink rather than following it, at the name or
    for any directory on the way (the directory is reached by open_dir_path).

    Sets ``mode``, or adds ``add`` to the current bits, of a directory or of
    a regular file with no other hard link (one may share its inode with a
    file outside the tree); anything else is refused. The checks and the
    chmod are about one pinned inode: on Linux an O_PATH descriptor (which
    needs no read permission and opens nothing, so not a FIFO or device
    either), chmod'd through its /proc/self/fd entry.
    """
    parent, name = parent_and_name(path)
    try:
        _chmod_beneath(parent, name, path, mode, add)
    finally:
        os.close(parent)


def _chmod_beneath(parent: int, name: str, path: Path, mode: int | None, add: int) -> None:
    o_path: int | None = getattr(os, "O_PATH", None)  # Linux only
    if o_path is not None:
        fd = os.open(name, o_path | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            os.chmod(f"/proc/self/fd/{fd}", _chmod_mode(os.fstat(fd), path, mode, add))
        finally:
            os.close(fd)
        return
    if os.geteuid() == 0:
        raise OSError(errno.ENOTSUP, f"this platform has no O_PATH, so root cannot pin "
                      f"{path} to check and chmod the same file; refusing to chmod it")
    # Not root (a development machine): this user can chmod only its own files
    # anyway, so the check and the no-follow chmod by name need no pinning.
    st = os.stat(name, dir_fd=parent, follow_symlinks=False)
    os.chmod(name, _chmod_mode(st, path, mode, add), dir_fd=parent, follow_symlinks=False)


def _chmod_mode(st: os.stat_result, path: Path, mode: int | None, add: int) -> int:
    """The new mode for the entry ``st`` describes, or OSError unless it is
    a directory or a regular file with no other link."""
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"{path} is a symlink; refusing to chmod through it")
    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
        raise NotPlainFileError(
            errno.EPERM, f"{path} is not a directory or a plain regular file (mode "
            f"{oct(st.st_mode)}, {st.st_nlink} links); refusing to chmod it")
    return mode if mode is not None else stat.S_IMODE(st.st_mode) | add


def mkdir_p_deploy(path: Path) -> None:
    """mkdir -p, giving each directory it makes to deploy (open_dir_path
    with ``create``: no link on the way is followed where deploy could have
    planted it).

    Plain ``Path.mkdir(parents=True, exist_ok=True)`` running as root leaves
    every new intermediate directory owned by root. A subsequent atomic-write
    from the unprivileged deploy shell then can't create a tempfile in the
    new directory and fails with EACCES — observed when `security suppress`
    tried to write the first entry into a root-owned `<project>/security/`
    that an earlier root-run code path had created.

    Directories that already exist are left alone: we don't re-own
    legitimately root-owned parents (/opt/boxmunge itself), nor one another
    process made first. Best-effort like `fchown_deploy`: silent when not
    running as root or when the deploy user does not yet exist.
    """
    os.close(open_dir_path(path, create=True))


def chown_tree_deploy(path: Path) -> None:
    """Best-effort chown of ``path`` and everything under it to deploy.

    For trees a root-run path (upgrade) copies that the deploy shell must
    later replace. Deploy can swap any entry for a link while this runs, so
    nothing is reached by name: the directory holding ``path`` is reached by
    open_dir_path, the top is opened beneath it without following a link
    (a file there is re-owned through its own descriptor, as _chown_entry
    does, and a link is left alone), the walk goes through directory
    descriptors (os.fwalk refuses a directory swapped for a link), and each
    entry is re-owned relative to its directory without following a link.
    """
    owner = fs_walk._deploy_owner()
    if not fs_walk.running_as_root() or owner is None:
        return
    try:
        parent, name = parent_and_name(path)
    except OSError as e:
        fs_walk._warn_chown(str(path), e)
        return
    try:
        try:
            top = os.open(name, _DIR_FLAGS, dir_fd=parent)
        except OSError as e:
            if e.errno not in (errno.ELOOP, errno.ENOTDIR):
                fs_walk._warn_chown(str(path), e)
                return
            try:
                _chown_entry(name, parent, str(path), owner)
            except OSError as e2:
                fs_walk._warn_chown(str(path), e2)
            return
        try:
            chown_open_tree_deploy(top, str(path))
        finally:
            os.close(top)
    finally:
        os.close(parent)


def chown_open_tree_deploy(top: int, label: str) -> None:
    """chown_tree_deploy for a directory the caller opened without following
    a link (``label`` names it in warnings): the descriptor itself, then
    everything under it, reached only through directory descriptors.

    A file with other links is skipped with a warning, always: its inode may
    be shared with a file outside the tree, which deploy must not gain.
    """
    owner = fs_walk._deploy_owner()
    if owner is None:
        return
    try:
        os.fchown(top, *owner)
    except OSError as e:
        fs_walk._warn_chown(label, e)
    for root, dirs, files, dirfd in os.fwalk(".", dir_fd=top, follow_symlinks=False):
        for name in dirs + files:
            where = os.path.join(label, root, name)
            try:
                _chown_entry(name, dirfd, where, owner)
            except OSError as e:
                fs_walk._warn_chown(where, e)


def _chown_entry(name: str, dirfd: int, where: str, owner: tuple[int, int]) -> None:
    """Re-own one entry through a descriptor opened on it without following a
    link, so the checks and the chown are about the same inode however the
    name is swapped meanwhile. A link is left alone (owning it grants nothing,
    and a chown by name could be raced). Only regular files and directories
    are re-owned; the open neither blocks on a FIFO nor takes a terminal."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
                     | os.O_CLOEXEC, dir_fd=dirfd)
    except OSError as e:
        if e.errno == errno.ELOOP:
            return
        raise
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            logging.getLogger("boxmunge").warning(
                "not re-owning %s: not a regular file or directory (mode %o)",
                where, st.st_mode)
            return
        if not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
            # Its inode may be shared with a file outside the tree. Already
            # deploy's (a `git clone --local` of a stage) is nothing to report.
            if st.st_uid != owner[0]:
                logging.getLogger("boxmunge").warning(
                    "not re-owning %s: it has %d links", where, st.st_nlink)
            return
        os.fchown(fd, *owner)
    finally:
        os.close(fd)


def copy_entry_nofollow(src_dir: int, name: str, dest_dir: int, *,
                        keep_owner: bool = False) -> None:
    """Copy entry ``name`` of the open directory ``src_dir`` into the open
    directory ``dest_dir``, never through a link on either side: a link is
    copied as a link; a regular file through descriptors that refuse a link
    and never block on a FIFO, its destination created exclusively (a name
    planted there is refused, not written through); a directory
    recursively, through directory descriptors. Modes are kept without the
    setuid and setgid bits. Anything else raises OSError.

    With ``keep_owner`` whoever could read a file or directory can read its
    copy: owner and group are kept, and where this process may not give them
    and the mode gives them more than everyone else, PermissionError is
    raised."""
    st = os.stat(name, dir_fd=src_dir, follow_symlinks=False)
    # Never setuid or setgid: root makes these files, in a tree deploy owns.
    mode = stat.S_IMODE(st.st_mode) & 0o1777
    if stat.S_ISLNK(st.st_mode):
        os.symlink(os.readlink(name, dir_fd=src_dir), name, dir_fd=dest_dir)
    elif stat.S_ISREG(st.st_mode):
        _copy_file(src_dir, name, dest_dir, mode, keep_owner)
    elif stat.S_ISDIR(st.st_mode):
        os.mkdir(name, 0o700, dir_fd=dest_dir)
        src = os.open(name, _DIR_FLAGS, dir_fd=src_dir)
        try:
            dest = os.open(name, _DIR_FLAGS, dir_fd=dest_dir)
            try:
                for child in sorted(os.listdir(src)):
                    copy_entry_nofollow(src, child, dest, keep_owner=keep_owner)
                if keep_owner:
                    _give_owner(dest, st, name)
                os.fchmod(dest, mode)
            finally:
                os.close(dest)
        finally:
            os.close(src)
    else:
        raise OSError(f"{name} is not a file, directory or link; refusing to copy it")


def _give_owner(fd: int, st: os.stat_result, name: str) -> None:
    now = os.fstat(fd)
    if (now.st_uid, now.st_gid) == (st.st_uid, st.st_gid):
        return
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
    except PermissionError as e:
        mode = stat.S_IMODE(st.st_mode)
        if (mode >> 6 | mode >> 3) & 0o5 & ~mode:   # read or search, not for others
            raise PermissionError(f"{name} belongs to {st.st_uid}:{st.st_gid}, which its "
                                  f"copy cannot, and mode {mode:o} lets only them read it") from e


def _copy_file(src_dir: int, name: str, dest_dir: int, mode: int, keep_owner: bool) -> None:
    src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                  dir_fd=src_dir)
    try:
        st = os.fstat(src)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{name} changed while it was copied; refusing to copy it")
        dest = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                       0o600, dir_fd=dest_dir)
        try:
            while chunk := os.read(src, 1 << 20):
                _write_all(dest, chunk, name)
            if keep_owner:
                _give_owner(dest, st, name)
            os.fchmod(dest, mode)
        finally:
            os.close(dest)
    finally:
        os.close(src)


def _write_all(fd: int, data: bytes, name: str) -> None:
    """Write all of ``data``. os.write may take less than it is given (a
    nearly full disk, a quota, a signal) and still succeed, so the rest is
    written until none is left: the error behind a short write surfaces on
    the next call instead of a truncated copy passing for a whole one. A
    write that takes nothing is an error, not a reason to spin."""
    left = memoryview(data)
    while left:
        written = os.write(fd, left)
        if written <= 0:
            raise OSError(errno.EIO, f"copying {name} wrote nothing with {len(left)} "
                          "bytes left; refusing to leave it truncated")
        left = left[written:]


def open_writable_dir(parent: int, name: str, path: Path, project: str) -> int:
    """Open the directory ``name`` in ``parent`` (``path``, for messages)
    without following a link, to be refilled by this process. Not as root,
    a directory someone else owns cannot be written: one that is empty
    (Docker's bind-mount create_host_path makes a missing source that way,
    owned by root) is replaced by one of this user's, since nothing depends
    on an empty directory's inode; any other is refused, naming the remedy,
    before anything in it changes. Raises OSError."""
    fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
    st = os.fstat(fd)
    if fs_walk.running_as_root() or st.st_uid == os.geteuid():
        return fd
    if os.listdir(fd):
        os.close(fd)
        raise OSError(errno.EACCES,
                      f"{path} is owned by uid {st.st_uid}, not by this user, so it cannot "
                      f"be refreshed. Rerun the command that failed with sudo in front (sudo "
                      f"boxmunge prod-deploy {project}, a bundle's after its upload; or the "
                      f"stage, promote or rollback you ran), or have a supervisor run "
                      f"chown -R deploy:deploy {path}, then run it again")
    os.close(fd)
    os.rmdir(name, dir_fd=parent)
    os.mkdir(name, 0o755, dir_fd=parent)
    print(f"  NOTE: replaced the empty {path}, owned by uid {st.st_uid} (Docker creates a "
          f"missing bind source that way), with one of this user's")
    return os.open(name, _DIR_FLAGS, dir_fd=parent)


def atomic_write_beneath(dir_fd: int, name: str, data: bytes, *, where: Path,
                         mode: int = 0o600) -> None:
    """Write ``name`` in the directory open at ``dir_fd`` atomically and
    durably: a temp made O_EXCL there, renamed over ``name``, every step
    relative to the descriptor. A link swapped in for the directory (once it
    is open) or for the temp leads nowhere. Given to deploy when root writes
    it, as atomic_write_bytes does. ``where`` names the directory in errors."""
    if name in ("", ".", "..") or "/" in name:
        raise ValueError(f"{where}: {name!r} is not a plain file name")
    tmp = f".{name}.{os.urandom(6).hex()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 mode, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            fs_walk.fchown_deploy(f.fileno(), str(where / tmp))
            os.fsync(f.fileno())
        os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise
    os.fsync(dir_fd)
