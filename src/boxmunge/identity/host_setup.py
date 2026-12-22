# SPDX-License-Identifier: Apache-2.0
"""The host side of the identity service: its directories and the proxy token.

Contract v2 §2.3 lets the control plane choose the host paths and requires
them owned by the containers' uids (64100-64103), which the userns remap
moves on the host: every owner here is `offset + container id`, with the
offset from userns.offset.required_offset, never a hard-coded number.

- identity/ (root 0711) holds the service's directories, each made with the
  owner and mode the contract lists (host_paths.SERVICE_DIRS), and root's own
  backups/ and compose.yml. /run/boxmunge-idp (root 0711) holds the socket
  directories, made again at every start (/run is a tmpfs).
- caddy/idp/ holds the proxy token. Every box has the directory, empty until
  the first identity start (install.sh, upgrade's system.sh), so Caddy's
  `./idp:/etc/caddy/idp:ro` mount always resolves. The token is minted at the
  first start: 64 hex characters and a newline, 0440, owned by Caddy's mapped
  uid (Caddy runs as its container's root, without DAC_OVERRIDE, and reads it
  as owner) with the mapped group 64100 (front reads it as group). The
  directory is root's, group the mapped 64100, mode 0751: Caddy's mapped uid
  is neither its owner nor in its group, so it needs the search bit to reach
  its own file; nobody but root can list or change the directory. Deploy can
  reach the name but not read it (EACCES). A caddy/ deploy could write would
  let deploy swap idp/, so then nothing is minted.
"""
from __future__ import annotations

import os
import secrets
import stat
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from boxmunge.identity import host_paths

TOKEN_MODE, TOKEN_DIR_MODE, ROOT_MODE = 0o440, 0o751, 0o711
TOKEN_BYTES = 65    # 64 lowercase hex characters and a newline (contract §2.3)
CADDY_UID = 0       # Caddy runs as its container's root (caddy/compose.yml sets no user)

Chown = Callable[[int, int, int], None]   # (fd, uid, gid)


class HostSetupError(Exception):
    """A host path is not what the identity service needs: the message names the fix."""


@dataclass(frozen=True)
class Mapped:
    """Host ids for container ids under the box's userns remap offset."""
    offset: int

    def uid(self, container_id: int) -> int:
        return self.offset + container_id

    @property
    def caddy(self) -> int:
        return self.offset + CADDY_UID


def _fchown(fd: int, uid: int, gid: int) -> None:
    os.fchown(fd, uid, gid)


def _open_dir(path: Path) -> int:
    from boxmunge.fs_walk import open_dir_path
    return open_dir_path(path)


def _ensure_dir(parent_fd: int, name: str, where: Path, uid: int, gid: int, mode: int, chown: Chown) -> None:
    """`name` under parent_fd as a directory with exactly this owner and mode (made if missing)."""
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
    except OSError as exc:
        raise HostSetupError(f"{where} is not a directory ({exc.strerror}). Move it aside as root, then "
                             f"retry: the identity service needs a directory there.") from exc
    try:
        chown(fd, uid, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def prepare_dirs(paths, mapped: Mapped, *, run_root: Path = host_paths.RUN_ROOT, chown: Chown = _fchown) -> None:
    """identity/ and /run/boxmunge-idp with the contract's owners and modes. Idempotent."""
    root = host_paths.identity_root(paths)
    for base, children in ((root, host_paths.SERVICE_DIRS), (run_root, host_paths.RUN_DIRS)):
        parent = _open_dir(base.parent)
        try:
            _ensure_dir(parent, base.name, base, 0, 0, ROOT_MODE, chown)
        finally:
            os.close(parent)
        fd = _open_dir(base)
        try:
            for name, (owner, group, mode) in children.items():
                _ensure_dir(fd, name, base / name, mapped.uid(owner), mapped.uid(group), mode, chown)
        finally:
            os.close(fd)


def ensure_token_dir(paths) -> None:
    """caddy/idp/, made empty (root:root 0750) where missing; one that exists is left as it is.
    The same step install.sh and the upgrade's system.sh run in shell."""
    caddy = _open_dir(paths.caddy)
    try:
        try:
            os.mkdir("idp", 0o750, dir_fd=caddy)
        except FileExistsError:
            st = os.stat("idp", dir_fd=caddy, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                raise HostSetupError(f"{host_paths.token_dir(paths)} is not a directory. Remove it as root, "
                                     f"then run the install again.") from None
    finally:
        os.close(caddy)


def caddy_writable_by_deploy(st: os.stat_result, deploy: tuple[int, frozenset[int]] | None) -> bool:
    """Could deploy (uid, every group it is in) create, rename or remove names in caddy/?"""
    if st.st_mode & stat.S_IWOTH:
        return True
    if deploy is None:
        return False
    uid, groups = deploy
    return st.st_uid == uid or (st.st_gid in groups and bool(st.st_mode & stat.S_IWGRP))


def _deploy_ids() -> tuple[int, frozenset[int]] | None:
    """deploy's uid and its primary and supplementary groups, or None with no deploy user."""
    from boxmunge.fs_walk import deploy_ids
    ids = deploy_ids()
    if ids is None:
        return None
    return ids[0], frozenset(os.getgrouplist("deploy", ids[1]))


def ensure_token(paths, mapped: Mapped, *, chown: Chown = _fchown, deploy=_deploy_ids) -> bool:
    """caddy/idp/ as root, group the mapped 64100, 0751, and the token in it,
    minted when there is none. True when it was minted now. A token that is
    there but not as this module writes it is refused, never replaced."""
    caddy_st = os.stat(paths.caddy, follow_symlinks=False)
    if not stat.S_ISDIR(caddy_st.st_mode) or caddy_writable_by_deploy(caddy_st, deploy()):
        raise HostSetupError(
            f"{paths.caddy} is writable by the deploy user (mode {stat.S_IMODE(caddy_st.st_mode):04o}), so deploy "
            f"could replace {host_paths.token_dir(paths)} and the identity service's proxy token was not "
            f"minted. Make it root's again: sudo chown root:deploy {paths.caddy} && sudo chmod 0750 "
            f"{paths.caddy}, then retry.")
    ensure_token_dir(paths)
    group = mapped.uid(host_paths.GROUP)
    fd = _open_dir(host_paths.token_dir(paths))
    try:
        chown(fd, 0, group)
        os.fchmod(fd, TOKEN_DIR_MODE)
        try:
            st = os.stat("proxy-token", dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            _mint(fd, mapped.caddy, group, chown)
            return True
        _check_token(fd, st, mapped.caddy, group, host_paths.token_file(paths))
        return False
    finally:
        os.close(fd)


def _mint(dir_fd: int, uid: int, gid: int, chown: Chown) -> None:
    tmp = f".proxy-token.{secrets.token_hex(8)}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o400, dir_fd=dir_fd)
    try:
        try:
            os.write(fd, (secrets.token_hex(32) + "\n").encode())
            chown(fd, uid, gid)
            os.fchmod(fd, TOKEN_MODE)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, "proxy-token", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise
    os.fsync(dir_fd)


def _check_token(dir_fd: int, st: os.stat_result, uid: int, gid: int, where: Path) -> None:
    problem = None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        problem = "is not a plain file"
    elif (st.st_uid, st.st_gid) != (uid, gid) or stat.S_IMODE(st.st_mode) != TOKEN_MODE:
        problem = (f"is {st.st_uid}:{st.st_gid} {stat.S_IMODE(st.st_mode):04o}, not "
                   f"{uid}:{gid} {TOKEN_MODE:04o}")
    elif st.st_size != TOKEN_BYTES:
        problem = f"is {st.st_size} bytes, not {TOKEN_BYTES}"
    if problem:
        raise HostSetupError(f"The identity service's proxy token {where} {problem}, so it was not used. "
                             f"Remove it as root (sudo rm {where}); the next start mints a new one.")
