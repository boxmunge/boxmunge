# SPDX-License-Identifier: Apache-2.0
"""The off-site snapshot and its signature, read from the remote into the
run's own directory. Nothing is written to the remote, and the project's
backups/ is not touched: the copy checked is the one the remote returned.
"""
from __future__ import annotations

import os
from pathlib import Path

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.offsite_expiry import remote_join
from boxmunge.recovery import could_not_run
from boxmunge.recovery.select import Chosen
from boxmunge.snapshot_trust import sidecar_name
from boxmunge.system_container import RCLONE_CONFIG, SystemContainerError, SystemTools

FETCH_TIMEOUT = 1800   # the run's own time limit ends it sooner


def fetch(tools: SystemTools, chosen: Chosen, directory: Path) -> None:
    """Copy the snapshot, and its signature when the remote has one (a
    snapshot without one is refused when it is opened)."""
    _cat(tools, chosen, chosen.name, directory)
    signature = sidecar_name(chosen.name)
    if signature in chosen.listed:
        _cat(tools, chosen, signature, directory)


def _cat(tools: SystemTools, chosen: Chosen, name: str, directory: Path) -> None:
    out = open_regular_nofollow(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        nothing = os.open(os.devnull, os.O_RDONLY)
        try:
            tools.pipe(["rclone", "cat", remote_join(chosen.remote, name), "--config",
                        RCLONE_CONFIG], stdin=nothing, stdout=out, timeout=FETCH_TIMEOUT)
        finally:
            os.close(nothing)
        got = os.fstat(out).st_size
    except SystemContainerError as e:
        raise could_not_run("remote", f"{name} could not be read from the remote: {e}") from e
    finally:
        os.close(out)
    if name == chosen.name and got != chosen.size:
        raise could_not_run("remote", f"{name}: the remote returned {got} of "
                                      f"{chosen.size} bytes")
