# SPDX-License-Identifier: Apache-2.0
"""Pin an app socket's inode before root connects. Never follow its name.

An app owns its socket directory and could replace admin.sock with a symlink
to another project's socket. O_PATH|O_NOFOLLOW plus procfs connects to the
already checked inode, including across a rename. There is no path-following
fallback on platforms without these Linux facilities.
"""
import os
import socket
import stat
import struct
from pathlib import Path

from boxmunge.fs_walk import open_dir_path


def connect(path: Path, *, uid: int, gid: int, timeout: float):
    if not hasattr(os, "O_PATH") or not hasattr(socket, "SO_PEERCRED"):
        raise OSError("Private app transport requires Linux O_PATH, procfs and peer credentials. Use the fixture API on a laptop.")
    parent = open_dir_path(path.parent)
    fd = None
    try:
        directory = os.fstat(parent)
        if directory.st_uid != uid or directory.st_gid != gid or stat.S_IMODE(directory.st_mode) != 0o700:
            raise OSError("App socket directory has the wrong owner or mode. Run ui app-keys provision for this project over SSH.")
        fd = os.open(path.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        entry = os.fstat(fd)
        if (not stat.S_ISSOCK(entry.st_mode) or entry.st_nlink != 1 or entry.st_uid != uid
                or entry.st_gid != gid or stat.S_IMODE(entry.st_mode) != 0o600):
            raise OSError("App admin endpoint is not its own private socket. Restart the app with the SDK socket helper.")
        peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer.settimeout(timeout)
            peer.connect(f"/proc/self/fd/{fd}")
            _, peer_uid, peer_gid = struct.unpack("iII", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if (peer_uid, peer_gid) != (uid, gid):
                raise OSError("App socket peer has the wrong mapped identity. Inspect its service user before retrying.")
            return peer
        except BaseException:
            peer.close()
            raise
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent)
