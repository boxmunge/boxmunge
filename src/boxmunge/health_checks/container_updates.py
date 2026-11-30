# SPDX-License-Identifier: Apache-2.0
"""Health check: container update status."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from boxmunge import fs_nofollow
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.container_update_dir import open_state_dir
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.supply_chain.inflight import inflight_targets, read_inflight
from boxmunge.supply_chain.timestamps import to_z

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths


_STALE_THRESHOLD_HOURS = 48


def check_container_updates(paths: BoxPaths) -> HealthCheck:
    """Check container-update state across all targets.

    Returns warn (status 1) if any target is in 'failed' state OR if any
    target's last_check is older than 48 hours. ok otherwise.

    Note: returns warn, not error, because container update failures are
    orthogonal to platform health and should not trigger platform rollback
    during the platform probation window.
    """
    interrupted = _interrupted(paths)
    state_dir = paths.container_update_state
    try:
        # Deploy owns it, in deploy's state/: listed and read through a
        # descriptor that refused a link (container_update_dir).
        dir_fd = open_state_dir(paths, create=False)
    except OSError as e:
        return HealthCheck(name="container-updates", status="warn",
                           detail="; ".join([*interrupted, f"{state_dir}: {e}"]))
    if dir_fd is None:
        if interrupted:
            return HealthCheck(name="container-updates", status="warn",
                               detail="; ".join(interrupted))
        return HealthCheck(name="container-updates", status="ok", detail="no state yet")

    failed: list[str] = []
    stale: list[str] = []
    unreadable: list[str] = []
    threshold = datetime.now(timezone.utc) - timedelta(hours=_STALE_THRESHOLD_HOURS)

    try:
        names = sorted(n for n in os.listdir(dir_fd) if n.endswith(".json"))
        for name in names:
            target = name[:-len(".json")]
            try:
                data = json.loads(read_text_nofollow(Path(name), dir_fd=dir_fd,
                                                     limit=fs_nofollow.READ_LIMIT_BYTES))
                last_check = data.get("last_check")
                ts = datetime.fromisoformat(last_check) if last_check else None
                if ts is not None and ts.tzinfo is None:
                    raise ValueError(f"last_check {last_check!r} has no timezone")
            except (json.JSONDecodeError, OSError, UnicodeDecodeError,
                    AttributeError, TypeError, ValueError) as e:
                # A state file nobody can read hides whether updates are working.
                unreadable.append(f"{target} ({type(e).__name__}: {e})")
                continue
            if data.get("last_status") == "failed":
                failed.append(target)
            if ts is not None and ts < threshold:
                stale.append(target)
    finally:
        os.close(dir_fd)

    problems = list(interrupted)
    if failed:
        problems.append(f"failed targets: {', '.join(failed)}")
    if stale:
        problems.append(f"stale (>48h since check): {', '.join(stale)}")
    if unreadable:
        problems.append(f"unreadable state in {state_dir}: {'; '.join(unreadable)}")
    if problems:
        return HealthCheck(name="container-updates", status="warn", detail="; ".join(problems))
    return HealthCheck(name="container-updates", status="ok", detail="all targets recent")


def _interrupted(paths: BoxPaths) -> list[str]:
    """An update whose in-flight record is still there (supply_chain.inflight)."""
    out = []
    for target in inflight_targets(paths):
        try:
            record = read_inflight(paths, target)
        except Exception as e:  # noqa: BLE001 — named, never hidden
            out.append(f"unreadable in-flight record of {target} ({type(e).__name__}: {e})")
            continue
        if record is not None:
            out.append(f"an update of {target} was interrupted at {to_z(record.started_at)}; "
                       f"the next container-update puts its previous approvals back")
    return out
