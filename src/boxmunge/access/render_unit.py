# SPDX-License-Identifier: Apache-2.0
"""How the gate gets deploy's SSH keys written: it starts a unit that does it, and waits.

The gate's own unit cannot write in a release slot, where the project keys lie. So
boxmunge-access-render.service, a short root unit, runs `access render` for it. Every
other caller is a root process that writes the files itself (keys_file.refresh).
"""
from __future__ import annotations

import subprocess
import time

from boxmunge.access import keys_file, store, version1
from boxmunge.access.ids import AccessFileError

UNIT = "boxmunge-access-render.service"
SECONDS = 10


def _start(seconds: float) -> None:
    try:
        result = subprocess.run(["systemctl", "start", UNIT], capture_output=True, text=True, check=False,
                                timeout=max(seconds, 0.1))
    except subprocess.TimeoutExpired:
        raise AccessFileError(f"{UNIT} did not finish within {SECONDS} seconds.") from None
    if result.returncode != 0:
        raise AccessFileError(f"{UNIT} failed: {result.stderr.strip()} Its log: sudo journalctl -u {UNIT}")


def refresh(paths) -> None:
    """Have the files written, and look that they are. Call it with the lock of the access
    file free, because the unit takes it."""
    if version1.authorized_keys() is None:
        return
    until = time.monotonic() + SECONDS
    for _ in range(2):           # a start can join a run that read the access file before this change
        _start(until - time.monotonic())
        stale = keys_file.out_of_date(paths, store.load_view(paths))
        if stale is None:
            return
    raise AccessFileError(f"{stale}.")
