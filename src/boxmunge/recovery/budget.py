# SPDX-License-Identifier: Apache-2.0
"""What a rehearsal may use: disk and memory looked at before it starts, and
a time limit. Short of disk or memory it is deferred, with the numbers; they
are recorded, and judge nothing else.

While it runs it also makes way for an upgrade. An upgrade waits for the jobs
gate, which a rehearsal holds shared; /proc/locks shows the wait, and the run
then stops, clears up and lets go within seconds.
"""
from __future__ import annotations

import os
import shutil
import signal
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from boxmunge.docker_run import DockerError
from boxmunge.health_checks.disk_space import docker_root
from boxmunge.host_metrics.procfs import parse_meminfo
from boxmunge.paths import BoxPaths
from boxmunge.recovery import COULD_NOT_RUN, DEFERRED, SKIPPED, Ended, could_not_run

TIME_LIMIT = 1800
SNAPSHOT_FACTOR = 3                 # the copy, the plaintext, the restored data
DISK_SPARE = 1024 ** 3
MEMORY_SPARE = 256 * 1024 ** 2      # and as much again for each service
POLL_SECONDS = 2.0
MEMINFO = Path("/proc/meminfo")
LOCKS = Path("/proc/locks")
MB = 1024 ** 2


def check(paths: BoxPaths, snapshot_size: int, services: int) -> dict[str, int]:
    """The numbers, in MB. Raises Ended (deferred) when either is short."""
    try:
        disk = min(shutil.disk_usage(where).free for where in (paths.state, _docker_disk()))
        memory = parse_meminfo(MEMINFO.read_text(encoding="ascii"))[1]
    except (OSError, ValueError, DockerError) as e:
        raise could_not_run("budget", f"free disk and memory could not be read: {e}") from e
    need_disk = SNAPSHOT_FACTOR * snapshot_size + DISK_SPARE
    need_memory = (services + 1) * MEMORY_SPARE
    short = [f"{what}: {free // MB} MB free, {need // MB} MB needed"
             for what, free, need in (("disk", disk, need_disk), ("memory", memory, need_memory))
             if free < need]
    if short:
        raise Ended(DEFERRED, "headroom", "; ".join(short))
    return {"disk_free_mb": disk // MB, "disk_needed_mb": need_disk // MB,
            "memory_free_mb": memory // MB, "memory_needed_mb": need_memory // MB}


def _docker_disk() -> Path:
    """Docker's data directory, or the nearest directory above it that this
    user may look at: the directory itself is root's."""
    where = Path(docker_root())
    while True:
        try:
            os.stat(where)
            return where
        except PermissionError:
            where = where.parent


class Cut(BaseException):
    """The run was ended from outside its own steps. Not an Exception, so no
    step's error handling mistakes it for that step's failure."""

    def __init__(self, ended: Ended) -> None:
        super().__init__(ended.reason)
        self.ended = ended


def _gate_locks(gate: Path) -> set[str]:
    """How the jobs gate is held, or waited for: READ, WRITE."""
    st = os.stat(gate)
    inode = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
    locks = ([f for f in entry.split()[1:] if f != "->"]
             for entry in LOCKS.read_text(encoding="ascii").splitlines())
    return {lock[2] for lock in locks
            if len(lock) >= 5 and lock[0] == "FLOCK" and lock[4] == inode}


@contextmanager
def limits(gate: Path, *, seconds: float = TIME_LIMIT) -> Iterator[None]:
    """Raise Cut in the block once the time is up or an upgrade waits. The
    caller holds the gate shared, and must be seen to: where /proc/locks does
    not show that, it would not show an upgrade either."""
    if "READ" not in _gate_locks(gate):
        raise could_not_run("box", f"{LOCKS} does not show who holds {gate}, so the run could "
                                   f"not make way for an upgrade")
    deadline = time.monotonic() + seconds

    def look(_signum: int, _frame: object) -> None:
        if time.monotonic() >= deadline:
            raise Cut(Ended(COULD_NOT_RUN, "time-limit",
                            f"it was not done after {seconds / 60:.0f} minutes"))
        if "WRITE" in _gate_locks(gate):
            raise Cut(Ended(SKIPPED, "upgrade", "an upgrade started, and the rehearsal made way"))

    previous = signal.signal(signal.SIGALRM, look)
    signal.setitimer(signal.ITIMER_REAL, POLL_SECONDS, POLL_SECONDS)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
