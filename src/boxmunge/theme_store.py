# SPDX-License-Identifier: Apache-2.0
"""Root-held, atomic theme publication and removal."""

import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import sys
from contextlib import contextmanager

from boxmunge.fs_walk import open_dir_path, rename_noreplace
from boxmunge.plugin_host import exact_mode
from boxmunge.theme_package import DIR_FLAGS, valid_id, parse_json

OWNER = 0


def theme_directory(paths):
    return paths.root / "ui" / "themes"


def _trusted(fd, label):
    info = os.fstat(fd)
    if info.st_uid != OWNER or info.st_mode & 0o022:
        raise ValueError(
            f"{label}: must be root-owned and not writable by group or others"
        )


def _directory(parent, name, create):
    if create:
        try:
            os.mkdir(name, 0o755, dir_fd=parent)
        except FileExistsError:
            pass
    fd = os.open(name, DIR_FLAGS, dir_fd=parent)
    try:
        _trusted(fd, name)
        if create:
            exact_mode(fd, name, 0o755)
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def _root(paths, create=False):
    root = open_dir_path(paths.root)
    ui = themes = None
    try:
        _trusted(root, paths.root)
        ui = _directory(root, "ui", create)
        themes = _directory(ui, "themes", create)
        yield ui, themes
    finally:
        if themes is not None:
            os.close(themes)
        if ui is not None:
            os.close(ui)
        os.close(root)


@contextmanager
def _locked(ui):
    fd = os.open(
        ".themes.lock",
        os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        0o600,
        dir_fd=ui,
    )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER or info.st_nlink != 1:
            raise ValueError("theme lock must be a plain root-owned file")
        exact_mode(fd, ".themes.lock", 0o600)
        # Take the themes lock before the appearance lock. appearance.set must
        # use this same order when it accepts custom IDs, never the reverse.
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _exchange(parent, source, dest):
    """Swap complete directories in one kernel operation, or fail."""
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        call = getattr(libc, "renameat2", None)
    elif sys.platform == "darwin":
        call = getattr(libc, "renameatx_np", None)
    else:
        call = None
    if call is None:
        raise OSError(errno.ENOTSUP, "atomic directory exchange is unavailable")
    if call(parent, os.fsencode(source), parent, os.fsencode(dest), 2) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), dest)


def _write(parent, name, data):
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=parent,
    )
    with os.fdopen(fd, "wb") as stream:
        exact_mode(stream.fileno(), name, 0o644)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _sweep(parent):
    """Remove root-owned staging directories while holding the themes lock."""
    for name in os.listdir(parent):
        match = re.fullmatch(
            r"\.([a-z][a-z0-9-]{1,31})\.[0-9a-f]{16}\.(new|remove)", name
        )
        if match is None or not valid_id(match[1]):
            continue
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode) and info.st_uid == OWNER:
            shutil.rmtree(name, dir_fd=parent)
            os.fsync(parent)


def install(paths, package):
    if os.geteuid() != OWNER:
        raise PermissionError(
            "Theme installation needs sudo boxmunge-server ui theme install."
        )
    metadata = dict(package.metadata)
    identity = metadata["id"]
    if not valid_id(identity):
        raise ValueError("invalid custom theme id")
    index = {
        "format": "boxmunge.theme-index/1",
        **metadata,
        "assets": {
            name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in sorted(package.assets.items())
        },
    }
    with _root(paths, create=True) as (ui, parent), _locked(ui):
        _sweep(parent)
        stage = f".{identity}.{secrets.token_hex(8)}.new"
        os.mkdir(stage, 0o700, dir_fd=parent)
        staged = None
        try:
            staged = os.open(stage, DIR_FLAGS, dir_fd=parent)
            for folder in ("fonts", "tex"):
                if any(name.startswith(folder + "/") for name in package.assets):
                    os.mkdir(folder, 0o700, dir_fd=staged)
                    child = os.open(folder, DIR_FLAGS, dir_fd=staged)
                    try:
                        for name, data in package.assets.items():
                            if name.startswith(folder + "/"):
                                _write(child, name.split("/")[1], data)
                        exact_mode(child, folder, 0o755)
                        os.fsync(child)
                    finally:
                        os.close(child)
            for name, data in package.assets.items():
                if "/" not in name:
                    _write(staged, name, data)
            _write(staged, "index.json", (json.dumps(index, indent=2) + "\n").encode())
            exact_mode(staged, stage, 0o755)
            os.fsync(staged)
            try:
                info = os.stat(identity, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                info = None
            if info is None:
                rename_noreplace(parent, stage, identity)
            else:
                existing = os.open(identity, DIR_FLAGS, dir_fd=parent)
                try:
                    _trusted(existing, identity)
                finally:
                    os.close(existing)
                _exchange(parent, stage, identity)
            os.fsync(parent)
        finally:
            if staged is not None:
                os.close(staged)
            # After an exchange, stage contains the previous complete version.
            try:
                os.stat(stage, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                shutil.rmtree(stage, dir_fd=parent)
    return index


def _index(parent, identity):
    child = os.open(identity, DIR_FLAGS, dir_fd=parent)
    try:
        _trusted(child, identity)
        fd = os.open(
            "index.json",
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=child,
        )
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _trusted(stream.fileno(), identity + "/index.json")
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("theme index must be a regular file")
            data = stream.read(256 * 1024 + 1)
            if len(data) > 256 * 1024:
                raise ValueError("theme index size limit exceeded")
        index = parse_json(data)
        if (
            not isinstance(index, dict)
            or index.get("format") != "boxmunge.theme-index/1"
            or index.get("id") != identity
            or any(
                not isinstance(index.get(k), str)
                for k in ("name", "version", "licence")
            )
        ):
            raise ValueError(f"{identity}: invalid theme index")
        return index
    finally:
        os.close(child)


def listing(paths):
    try:
        with _root(paths) as (_, parent):
            result = []
            for identity in sorted(os.listdir(parent)):
                if identity.startswith("."):
                    continue
                try:
                    if not valid_id(identity):
                        raise ValueError("invalid installed theme directory")
                    result.append(_index(parent, identity))
                except (OSError, ValueError) as exc:
                    result.append({"id": identity, "error": str(exc)})
            return result
    except FileNotFoundError as exc:
        # Only an absent store means an empty list.
        if exc.filename in {"ui", "themes"}:
            return []
        raise


def remove(paths, identity):
    if os.geteuid() != OWNER:
        raise PermissionError(
            "Theme removal needs sudo boxmunge-server ui theme remove."
        )
    if not valid_id(identity):
        raise ValueError("invalid custom theme id")
    from boxmunge.api import appearance, root_state

    with _root(paths) as (ui, parent), _locked(ui):
        _sweep(parent)
        with root_state.lock(root_state.path(paths, "appearance.lock")):
            if appearance.stored(paths).get("theme") == identity:
                raise ValueError(
                    f"Theme {identity} is selected by appearance; select another theme before removing it."
                )
            child = os.open(identity, DIR_FLAGS, dir_fd=parent)
            try:
                _trusted(child, identity)
            finally:
                os.close(child)
            tombstone = f".{identity}.{secrets.token_hex(8)}.remove"
            rename_noreplace(parent, identity, tombstone)
            os.fsync(parent)
            shutil.rmtree(tombstone, dir_fd=parent)
