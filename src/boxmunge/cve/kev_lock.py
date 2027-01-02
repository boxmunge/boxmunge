# SPDX-License-Identifier: Apache-2.0
"""One change of the known-exploited lists at a time.

``state/.kev-lists.lock`` is held from reading a cached list to replacing it,
with the withdrawals that go with it, and while `security resume` accepts a
withdrawal: two refreshes at once (a KEV watch tick and a `security scan
<project>`, which does not take the fleet lock) could otherwise each write
back what they read and lose the other's record. Root and deploy both take
it. It is innermost: taken under the fleet lock or a project lock, never the
other way round, and never held across a download.
"""
from __future__ import annotations

import fcntl
import time
from collections.abc import Iterator
from contextlib import contextmanager

from boxmunge.lock_file import LockFile
from boxmunge.paths import BoxPaths

# It is only held to read and write a few small files.
WAIT_SECONDS = 30.0
_POLL_SECONDS = 0.05


class KevLockError(Exception):
    """The lock could not be taken; nothing was changed."""


@contextmanager
def lists_lock(paths: BoxPaths) -> Iterator[None]:
    """Hold the lock for the block. Waits at most WAIT_SECONDS. Raises
    KevLockError."""
    path = paths.kev_lists_lock
    try:
        lock = LockFile(path)
    except OSError as e:
        raise KevLockError(f"cannot open the lock {path}: {e}") from e
    with lock:
        deadline = time.monotonic() + WAIT_SECONDS
        try:
            while not lock.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB):
                if time.monotonic() >= deadline:
                    raise KevLockError(f"another refresh of the known-exploited lists has held "
                                       f"{path} for {WAIT_SECONDS:.0f}s")
                time.sleep(_POLL_SECONDS)
        except OSError as e:
            raise KevLockError(f"cannot take the lock {path}: {e}") from e
        yield
