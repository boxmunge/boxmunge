# SPDX-License-Identifier: Apache-2.0
"""The walk to a directory root acts beneath, and who owns what it makes.

open_dir_path reaches a directory one component at a time from /, never
letting the kernel resolve more than one name: a link is followed only
where it sits in a directory only root (or the caller's own user) can
change, and then its target is walked the same way, component by
component, under the same rule. Everything root does by name in a
directory deploy can write starts from a descriptor this walk returns.

Directories it makes for root are handed to deploy by publish-by-rename:
made under a private name, checked and re-owned through a descriptor, then
renamed into place without replacing anything. A concurrent maker of the
same name simply wins, and the loser opens the winner.
"""
from __future__ import annotations

import ctypes
import errno
import logging
import os
import pwd
import stat
import sys
from collections import deque
from collections.abc import Sequence
from contextlib import suppress
from pathlib import Path

from boxmunge.paths import DEFAULT_ROOT

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

# As the kernel's own bound on links followed in one path lookup.
MAX_LINKS = 40

# A link at one of these names directly in the box root is refused, never
# followed, though only root can make one: the upgrade shim opens state
# no-follow, so Python agrees. The walk recognises BOX_ROOT by its identity,
# not its path, so a link above it (/opt itself) cannot hide one.
BOX_ROOT = DEFAULT_ROOT
NO_LINK_NAMES = frozenset({"state", "projects"})


def running_as_root() -> bool:
    """Whether boxmunge runs as root. The real uid: boxmunge is never
    installed setuid, so it equals the effective one (root by login or
    sudo), and every root-only path here and in git_slot asks this."""
    return os.getuid() == 0


def deploy_ids() -> tuple[int, int] | None:
    """deploy's (uid, gid), or None when there is no deploy user (bootstrap
    not done yet, or a dev/test machine). Whoever asks."""
    try:
        pw = pwd.getpwnam("deploy")
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


def _deploy_owner() -> tuple[int, int] | None:
    """deploy's (uid, gid) when running as root and deploy exists, else None:
    with no deploy user there is nothing to hand ownership to."""
    return deploy_ids() if running_as_root() else None


def _warn_chown(what: str, e: OSError) -> None:
    # Audit I-NEW-1 / C-NEW-4: perms drift, ENOSPC, EROFS, EIO and races
    # are logged for a forensic trail but do not raise; the caller uses
    # this best-effort and a real perms problem resurfaces where the file
    # is needed.
    logging.getLogger("boxmunge").warning("chown(%s, deploy) failed: %s", what, e)


def fchown_deploy(fd: int, what: str) -> None:
    """Best-effort chown of an open descriptor to deploy, when running as
    root and deploy exists (see _warn_chown)."""
    owner = _deploy_owner()
    if owner is None:
        return
    try:
        os.fchown(fd, *owner)
    except OSError as e:
        _warn_chown(what, e)


def _named(e: OSError, path: Path | str) -> OSError:
    """``e`` again (the same OSError subclass), naming ``path`` rather than
    the bare name a call relative to a descriptor reports."""
    return OSError(e.errno, e.strerror, str(path))


def _trusted_dir(st: os.stat_result) -> bool:
    """A directory only root or this process's own user can change: a link
    in it was put there by one of them. Anything else (to root, every
    directory deploy owns or can write) may hold a link planted to redirect us."""
    return st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022


def open_dir_path(path: Path, *, create: bool = False) -> int:
    """A descriptor of the directory at ``path``, reached one component at a
    time from /, each opened with O_NOFOLLOW. A link is followed only where
    _trusted_dir trusts the directory holding it, and then by walking its
    target the same way (absolute from /, relative from the link's
    directory), so every component of the target is held to the same rule.
    A link deploy could have planted is refused (ELOOP or ENOTDIR), as is a
    target with ``..``, more than MAX_LINKS links, and a link named in
    NO_LINK_NAMES directly in the box root. With ``create``, a missing component is made, as
    mkdir -p does, and given to deploy when root makes it. Raises OSError."""
    pending = deque(Path(os.path.abspath(path)).parts[1:])
    fd = os.open("/", _DIR_FLAGS)
    here, links = Path("/"), 0
    try:
        while pending:
            part = pending.popleft()
            child = _open_child(fd, part, here / part, create)
            if child is not None:
                os.close(fd)
                fd, here = child, here / part
                continue
            links += 1
            target = _link_target(fd, part, here / part, links)
            if target.startswith("/"):
                os.close(fd)
                fd, here = os.open("/", _DIR_FLAGS), Path("/")
            pending.extendleft(reversed([c for c in target.split("/") if c not in ("", ".")]))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_child(fd: int, part: str, where: Path, create: bool) -> int | None:
    """A descriptor of directory ``part`` in ``fd``, or None for a link
    there that the walk may follow (the caller expands it)."""
    try:
        return os.open(part, _DIR_FLAGS, dir_fd=fd)
    except FileNotFoundError as e:
        if not create:
            raise _named(e, where) from e
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR) and _is_link(fd, part) \
                and _trusted_dir(os.fstat(fd)):
            return None
        raise _named(e, where) from e
    return _make_child(fd, part, where)


def _is_link(fd: int, part: str) -> bool:
    try:
        return stat.S_ISLNK(os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _link_target(fd: int, part: str, where: Path, links: int) -> str:
    if links > MAX_LINKS:
        raise OSError(errno.ELOOP, f"{where}: more than {MAX_LINKS} links on the way; "
                      f"refusing to follow them")
    if part in NO_LINK_NAMES and _is_box_root(fd) and part in linked_tree_names(BOX_ROOT):
        raise OSError(errno.ELOOP, f"{where} is a symlink, and boxmunge does not follow one "
                      f"there (the upgrade cannot either). To keep it on another disk, "
                      f"bind-mount the real directory at {where} instead (an fstab bind "
                      f"entry) and remove the link")
    try:
        target = os.readlink(part, dir_fd=fd)
    except OSError as e:
        raise _named(e, where) from e
    if ".." in target.split("/"):
        raise OSError(errno.ELOOP, f"{where} is a link to {target}, which climbs with ..; "
                      f"refusing to follow it. Point it at the real directory by an "
                      f"absolute path")
    return target


def linked_tree_names(root: Path) -> list[str]:
    """The NO_LINK_NAMES that are links directly in ``root``: what the walk
    refuses in BOX_ROOT, and what readiness's box.linked_tree reports for
    a box's root. One function, so the two cannot disagree."""
    return [name for name in sorted(NO_LINK_NAMES) if os.path.islink(root / name)]


def _is_box_root(fd: int) -> bool:
    """Whether the open directory ``fd`` is BOX_ROOT, however it was
    reached (BOX_ROOT itself may sit below a link). No box root, no match."""
    try:
        root = os.stat(BOX_ROOT)
    except FileNotFoundError:
        return False
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino) == (root.st_dev, root.st_ino)


def _make_child(fd: int, part: str, where: Path) -> int | None:
    """Make directory ``part`` in ``fd`` and open it (whatever is there
    once it exists, a trusted link included, through the walk's rules)."""
    made = _make(fd, part, where)
    return made if made is not None else _open_child(fd, part, where, create=False)


def _make(fd: int, part: str, where: Path, mode: int = 0o777) -> int | None:
    """Root hands a new directory to deploy by publishing it (_publish),
    returning its descriptor; anyone else just makes it. None when the
    caller is to open what is there (its own, or another process's)."""
    if _deploy_owner() is not None:
        return _publish(fd, part, where, mode)
    try:
        os.mkdir(part, mode, dir_fd=fd)
    except FileExistsError:
        pass   # another process made it first
    except OSError as e:
        raise _named(e, where) from e
    return None


def open_or_make_beneath(dir_fd: int, part: str, where: Path, mode: int = 0o777) -> int:
    """A descriptor of directory ``part`` in the open ``dir_fd``, made if
    missing (published to deploy when root makes it, as open_dir_path
    does). No link is followed, trusted or not. Raises OSError."""
    try:
        return os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    except OSError as e:
        raise _named(e, where) from e
    made = _make(dir_fd, part, where, mode)
    if made is not None:
        return made
    try:
        return os.open(part, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as e:
        raise _named(e, where) from e


def _publish(fd: int, part: str, where: Path, mode: int = 0o777) -> int | None:
    """Make ``part`` for deploy: a new directory under a private name,
    opened no-follow, checked to be this user's and empty (so nothing
    swapped in for it is handed over), given to deploy through the
    descriptor, then renamed to ``part`` without replacing anything. None
    when another process published ``part`` first: the caller opens it."""
    temp = f".{part}.{os.urandom(8).hex()}.new"
    try:
        os.mkdir(temp, mode, dir_fd=fd)
        new = os.open(temp, _DIR_FLAGS, dir_fd=fd)
    except OSError as e:
        raise _named(e, where.parent / temp) from e
    try:
        st = os.fstat(new)
        if st.st_uid != os.geteuid() or os.listdir(new):
            raise OSError(errno.EEXIST, f"{where.parent / temp} was replaced between its "
                          f"mkdir and its open (owner uid {st.st_uid}, or not empty); "
                          f"refusing to hand it to deploy")
        fchown_deploy(new, str(where))
        try:
            rename_noreplace(fd, temp, part)
        except OSError as e:
            with suppress(OSError):   # gone or busy: e is the error to report
                os.rmdir(temp, dir_fd=fd)
            if e.errno in (errno.EEXIST, errno.ENOTEMPTY):
                os.close(new)
                return None
            raise _named(e, where) from e
    except BaseException:
        os.close(new)
        raise
    return new


def rename_noreplace(dir_fd: int, src: str, dst: str, *, dest_dir_fd: int | None = None) -> None:
    """renameat(2) of ``src`` to ``dst`` in ``dir_fd`` that fails with
    EEXIST rather than replace anything at ``dst`` (an empty directory
    included, which a plain rename replaces): renameat2's RENAME_NOREPLACE
    on Linux, renameatx_np's RENAME_EXCL on macOS. Refused elsewhere."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        call, flag = getattr(libc, "renameat2", None), 1
    elif sys.platform == "darwin":
        call, flag = getattr(libc, "renameatx_np", None), 0x4
    else:
        call, flag = None, 0
    if call is None:
        raise OSError(errno.ENOTSUP, f"this platform ({sys.platform}) has no rename that "
                      f"refuses to replace; cannot publish {dst}")
    target = dir_fd if dest_dir_fd is None else dest_dir_fd
    if call(dir_fd, os.fsencode(src), target, os.fsencode(dst), flag) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), dst)


def parent_and_name(path: Path) -> tuple[int, str]:
    """open_dir_path of ``path``'s directory, and the name in it. The caller
    closes the descriptor."""
    name = Path(os.path.abspath(path)).name
    if not name:
        raise OSError(errno.EINVAL, f"{path} names no file")
    return open_dir_path(Path(os.path.abspath(path)).parent), name


def descend(dir_fd: int, parts: Sequence[str], label: Path | str) -> int:
    """A new descriptor of the directory ``parts...`` below the open
    directory ``dir_fd`` (which stays open), each component opened with
    O_NOFOLLOW: a link at any depth is refused (ELOOP or ENOTDIR), never
    followed. ``label`` names ``dir_fd`` in errors. Raises OSError."""
    fd = os.dup(dir_fd)
    try:
        for part in parts:
            if part in ("", ".", "..") or "/" in part:
                raise OSError(errno.EINVAL, f"{label}: {'/'.join(parts)} is not a plain "
                              f"relative path")
            child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_dir_beneath(root: Path, parts: Sequence[str]) -> int:
    """A descriptor of the directory ``root/parts...``: ``root`` reached by
    open_dir_path, then descend (no component below it may be a link).
    Raises OSError."""
    top = open_dir_path(root)
    try:
        return descend(top, parts, root)
    finally:
        os.close(top)
