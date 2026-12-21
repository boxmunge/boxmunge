# SPDX-License-Identifier: Apache-2.0
"""Explicit local listeners for marked fixture boxes. No installed-mode fallback."""
import os
import socket
import stat

from boxmunge.admin_manifest import contract
from boxmunge.app_bridge import AppRelay
from boxmunge.app_socket import connect as installed_connect
from boxmunge.app_transport import UnixTransport
from boxmunge.fs_walk import open_dir_path
from boxmunge.manifest import load_manifest
from boxmunge.paths import validate_project_name


def mappings(paths, values):
    result = {}
    for value in values:
        project, separator, raw = value.partition("=")
        validate_project_name(project, paths=paths)
        if not separator or not raw or project in result:
            raise ValueError("Send each --dev-app once as PROJECT=/absolute/path/admin.sock.")
        from pathlib import Path
        path = Path(raw)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("A dev app socket needs an absolute path without parent steps.")
        if not paths.project_manifest(project).is_file():
            raise ValueError(f"Dev project {project} is missing from this fixture. Add its manifest or choose a fixture project.")
        parent = open_dir_path(path.parent)
        try:
            _directory(parent)
        finally:
            os.close(parent)
        if path in result.values():
            raise ValueError("Each dev project needs its own admin socket and signing audience.")
        result[project] = path
    return result


def _directory(fd):
    entry = os.fstat(fd)
    if (entry.st_uid, entry.st_gid, stat.S_IMODE(entry.st_mode)) != (os.getuid(), os.getgid(), 0o700):
        raise ValueError('A dev admin socket needs a private 0700 parent owned by your current UID/GID. Set its group to your primary group (chgrp "$(id -gn)" DIR) before starting the listener.')


def connector(path, *, uid, gid, timeout):
    if (uid, gid) != (os.getuid(), os.getgid()):
        raise OSError("Dev app binding differs from the current local UID/GID. Recreate its fixture key.")
    if hasattr(os, "O_PATH") and hasattr(socket, "SO_PEERCRED"):
        return installed_connect(path, uid=uid, gid=gid, timeout=timeout)
    parent = open_dir_path(path.parent)
    try:
        _directory(parent)
        before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISSOCK(before.st_mode) or before.st_nlink != 1 or
                (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode)) != (uid, gid, 0o600)):
            raise OSError("Dev app listener must be your own plain 0600 Unix socket.")
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(timeout)
            peer.connect(str(path))
            if hasattr(peer, "getpeereid") and peer.getpeereid() != (uid, gid):
                raise OSError("Dev app listener belongs to another local identity.")
            after = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                raise OSError("Dev app socket changed during connection; retry after restarting it.")
            return peer
        except BaseException:
            peer.close()
            raise
    finally:
        os.close(parent)


def relay(paths, keys, configured):
    from boxmunge.api.dev.controls import FakeApps
    class LocalApps(FakeApps):
        def __init__(self):
            super().__init__(paths, keys)
            self.transport, self.event_connector = UnixTransport(connector=connector), connector

        def socket_path(self, project):
            return configured[project] if project in configured else super().socket_path(project)

        def data(self, params, principal):
            if params["project"] in configured:
                return AppRelay.data(self, params, principal)
            return super().data(params, principal)

        def action(self, params, principal, plan, job_id, **kwargs):
            if params["project"] in configured:
                return AppRelay.action(self, params, principal, plan, job_id, **kwargs)
            return super().action(params, principal, plan, job_id, **kwargs)

        async def open_events(self, project, specification):
            if project in configured:
                return await AppRelay.open_events(self, project, specification)
            return await super().open_events(project, specification)
    for project in configured:
        contract(load_manifest(paths.project_manifest(project)))
    return LocalApps()
