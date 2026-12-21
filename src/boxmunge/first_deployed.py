# SPDX-License-Identifier: Apache-2.0
"""When a project was first deployed: set once, never moved.

Deploys (commands.deploy_steps) and plugin activation (plugin_backend) both
stamp it, so health can tell a young project's missing first backup from a
missing one that is overdue.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from boxmunge.paths import BoxPaths
from boxmunge.state import read_state, write_state


def first_deployed_value(current: dict[str, Any], now_iso: str) -> str | None:
    """The state's first_deployed_at, or now when this is the first deploy
    (no current_ref yet). A project deployed before this was kept has neither:
    its age is unknown, so it is never "young" (None)."""
    return current.get("first_deployed_at") or (now_iso if "current_ref" not in current else None)


def stamp_first_deployed(paths: BoxPaths, project: str) -> None:
    """Record the first deploy of a project that has no deploy state of its
    own (a plugin install). Leaves a project that has deployed before alone."""
    path = paths.project_deploy_state(project)
    current = read_state(path)
    first = first_deployed_value(current, datetime.now(timezone.utc).isoformat())
    if first is not None and current.get("first_deployed_at") != first:
        write_state(path, {**current, "first_deployed_at": first})
