# SPDX-License-Identifier: Apache-2.0
"""Create the protected spool, keeping unexpected entries for inspection."""
import os
import secrets
import stat
import sys

from boxmunge.fs_walk import open_dir_path, rename_noreplace


def _reject(parent, name, label):
    rejected = name + '.rejected-' + secrets.token_hex(16)
    os.mkdir(rejected, 0o700, dir_fd=parent)
    fd = os.open(rejected, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        os.fchown(fd, os.geteuid(), 0 if os.geteuid() == 0 else os.getegid())
        os.fchmod(fd, 0o700)
        try:
            rename_noreplace(parent, name, 'entry', dest_dir_fd=fd)
        except FileNotFoundError:
            return
        os.fsync(fd)
        os.fsync(parent)
        print(f'Plugin requests: moved {label} aside to {rejected}/entry.', file=sys.stderr)
    finally:
        os.close(fd)


def _repair(parent, name, label, *, mode, owner, gid):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if info is not None and (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner):
        _reject(parent, name, label)
    try:
        os.mkdir(name, mode, dir_fd=parent)
    except FileExistsError:
        pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        os.fchown(fd, owner, gid)
        os.fchmod(fd, mode)
        return fd
    except BaseException:
        os.close(fd)
        raise


def prepare_spool(spool):
    paths = spool.paths
    state = open_dir_path(paths.state)
    try:
        try:
            os.stat('plugin-requests', dir_fd=state, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            _reject(state, 'plugin-requests', str(paths.state / 'plugin-requests'))
    finally:
        os.close(state)
    root = open_dir_path(paths.root)
    try:
        parent = _repair(root, 'spool', str(spool.base.parent), mode=0o755, owner=spool.owner, gid=0 if spool.owner == 0 else os.getegid())
    finally:
        os.close(root)
    try:
        base = _repair(parent, 'plugin-requests', str(spool.base), mode=0o755, owner=spool.owner, gid=0 if spool.owner == 0 else os.getegid())
    finally:
        os.close(parent)
    try:
        for name, mode in [('queue', 0o1730), ('staging', 0o1730), ('results', 0o750), ('processing', 0o700), ('rejected', 0o700)]:
            gid = spool.group if name in ('queue', 'staging', 'results') else (0 if spool.owner == 0 else os.getegid())
            os.close(_repair(base, name, str(spool.base / name), mode=mode, owner=spool.owner, gid=gid))
    finally:
        os.close(base)
