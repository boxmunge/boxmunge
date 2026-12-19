# SPDX-License-Identifier: Apache-2.0
"""Who may use the setup helper: root in the apid worker's own systemd unit.

The socket is already root:root 0600 in a root 0700 directory, so only root
connects. On top of that, the peer must be uid 0 and its process must sit in
exactly the worker unit's cgroup: the unified (cgroup v2) line
`0::/system.slice/boxmunge-apid-worker.service`. Every process in that
cgroup is admitted, the worker's own children (the Docker CLI it runs)
included: they run the worker's code, under its sandbox.

The process is identified by a pidfd (SO_PEERPIDFD, Linux 6.5+; Debian 13
runs 6.12), taken from the socket itself, so a peer that exits and has its
pid reused while the cgroup is read is caught: the pidfd is checked alive
after the read. A kernel without SO_PEERPIDFD falls back to SO_PEERCRED's
pid alone, which leaves that small reuse window open (the peer would still
have had to be root to connect).
"""
from __future__ import annotations

import errno
import os
import signal
import socket
import struct
from pathlib import Path

from boxmunge.setup_lane import WORKER_UNIT

ROOT_UID = 0
CGROUP_LINE = f"0::/system.slice/{WORKER_UNIT}"
# Linux's value; Python defines the constant only from 3.14.
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)


def _cgroup_lines(pid: int) -> list[str]:
    return Path(f"/proc/{pid}/cgroup").read_text().splitlines()


def _peer_pidfd(conn: socket.socket) -> int | None:
    """The peer's pidfd; None only on a kernel without SO_PEERPIDFD
    (ENOPROTOOPT). Any other failure raises: the caller refuses."""
    try:
        return conn.getsockopt(socket.SOL_SOCKET, SO_PEERPIDFD)
    except OSError as e:
        if e.errno == errno.ENOPROTOOPT:
            return None   # an older kernel: fall back to the SO_PEERCRED pid
        raise


def _pidfd_pid(pidfd: int) -> int:
    """The pid a pidfd names; -1 once that process has exited."""
    for line in Path(f"/proc/self/fdinfo/{pidfd}").read_text().splitlines():
        if line.startswith("Pid:"):
            return int(line.split()[1])
    return -1


def _alive(pidfd: int) -> bool:
    try:
        signal.pidfd_send_signal(pidfd, 0)
    except ProcessLookupError:
        return False
    return True


def peer_is_worker(conn: socket.socket) -> bool:
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, _gid = struct.unpack("3i", creds)
    if uid != ROOT_UID:
        return False
    try:
        pidfd = _peer_pidfd(conn)
    except OSError:
        return False   # fail closed: only a missing feature falls back
    try:
        if pidfd is not None:
            pid = _pidfd_pid(pidfd)
            if pid <= 0:
                return False
        try:
            if CGROUP_LINE not in _cgroup_lines(pid):
                return False
        except OSError:
            return False
        return pidfd is None or _alive(pidfd)
    finally:
        if pidfd is not None:
            os.close(pidfd)
