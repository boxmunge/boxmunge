# SPDX-License-Identifier: Apache-2.0
"""Pause-state primitives for projects.

A project is "paused" iff state/deploy/<project>.paused.json exists.
This file is the single source of truth for pause state — deploy.json
is never extended with a paused field.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from boxmunge.fs_nofollow import mkdir_p_deploy, unlink_nofollow
from boxmunge import restart_hold
from boxmunge.compose_stop import compose_stop
from boxmunge.fileutil import atomic_write_text
from boxmunge.paths import BoxPaths
from boxmunge.state import read_state


def is_paused(project_name: str, paths: BoxPaths) -> bool:
    """True if the project has been paused: anything is at its record's
    name, a link included (reading the record then refuses it)."""
    return os.path.lexists(paths.project_paused_state(project_name))


def write_paused_state(
    project_name: str, paths: BoxPaths, reason: str | None = None,
    snapshot: dict[str, Any] | None = None,
) -> None:
    """Mark the project as paused. Records UTC timestamp; reason optional.

    The record says ``action_complete: false`` until mark_pause_complete:
    the maintenance page, the stop and the restart-policy hold all landed.
    ``snapshot`` is the one the pause took before its stop, kept here so the
    run that finishes an incomplete pause can still pair it
    (commands/pause_snapshot).
    """
    data: dict[str, Any] = {
        "paused_at": datetime.now(timezone.utc).isoformat(),
        "action_complete": False,
    }
    if reason is not None:
        data["reason"] = reason
    if snapshot is not None:
        data["snapshot"] = snapshot
    mkdir_p_deploy(paths.project_paused_state(project_name).parent)
    atomic_write_text(
        paths.project_paused_state(project_name),
        json.dumps(data, indent=2) + "\n",
    )


def _update_paused_state(project_name: str, paths: BoxPaths, **fields: Any) -> None:
    state = read_paused_state(project_name, paths)
    if state is None:
        raise ValueError(f"project {project_name!r} is not paused")
    atomic_write_text(
        paths.project_paused_state(project_name),
        json.dumps({**state, **fields}, indent=2) + "\n",
    )


def pause_action_complete(project_name: str, paths: BoxPaths) -> bool:
    """True if the project is paused and its pause record does not say a
    step is still missing. A record from before the field existed counts as
    complete: the pause that wrote it had reported success."""
    state = read_paused_state(project_name, paths)
    return state is not None and state.get("action_complete", True) is True


def pause_incomplete(project_name: str, paths: BoxPaths) -> bool:
    """True if the project is marked paused but the pause did not finish:
    it may still be serving, or running."""
    return is_paused(project_name, paths) and not pause_action_complete(project_name, paths)


def record_pause_snapshot(project_name: str, paths: BoxPaths, snapshot: dict[str, Any]) -> None:
    """The snapshot a run finishing the pause took in place of the first."""
    _update_paused_state(project_name, paths, snapshot=snapshot)


def mark_pause_complete(project_name: str, paths: BoxPaths) -> None:
    _update_paused_state(project_name, paths, action_complete=True)


def mark_pause_incomplete(project_name: str, paths: BoxPaths) -> None:
    """A step of keeping it paused failed: `pause` finishes it."""
    _update_paused_state(project_name, paths, action_complete=False)


def awaiting_deploy(project_name: str, paths: BoxPaths) -> bool:
    """True if `resume --no-start` handed the pause to the next deploy: the
    project stays paused for everything else (maintenance page, stopped
    containers, held restart policies, timers skip it), but a deploy or
    promote may start it, and the pause ends once that start has run."""
    state = read_paused_state(project_name, paths)
    return state is not None and state.get("awaiting_deploy") is True


def mark_awaiting_deploy(project_name: str, paths: BoxPaths) -> None:
    _update_paused_state(project_name, paths, awaiting_deploy=True)


def hold_restart_policies(project_name: str, paths: BoxPaths) -> None:
    """Keep a paused project's containers stopped across a Docker restart.

    Sets each container's restart policy to "no" and saves the originals in
    the pause record (see boxmunge.restart_hold). Raises DockerError.
    """
    state = read_paused_state(project_name, paths) or {}
    restart_hold.hold(
        project_name, state.get("restart_policies") or {},
        lambda saved: _update_paused_state(project_name, paths, restart_policies=saved),
    )


def stop_again(project_name: str, paths: BoxPaths) -> None:
    """A start that failed part-way on a paused project (resume, or the deploy
    a pause was handed to): stop what it started and hold the restart
    policies again, so the project is paused as before. Raises DockerError."""
    files = ["compose.yml"] + (["compose.boxmunge.yml"]
                               if paths.project_compose_override(project_name).exists() else [])
    compose_stop(paths.project_dir(project_name), compose_files=files,
                 project_name=project_name)
    hold_restart_policies(project_name, paths)


def release_restart_policies(project_name: str, paths: BoxPaths) -> None:
    """Give a paused project's containers their saved restart policies back.
    Raises DockerError."""
    state = read_paused_state(project_name, paths) or {}
    restart_hold.release(project_name, state.get("restart_policies") or {})


def hand_over_restart_policies(
    project_name: str, paths: BoxPaths, saved: dict[str, str],
) -> None:
    """A quarantine lifted while paused passes its saved originals to the
    pause record, so the containers stay held until `resume`."""
    state = read_paused_state(project_name, paths) or {}
    merged = restart_hold.originals(state.get("restart_policies") or {}, saved)
    _update_paused_state(project_name, paths, restart_policies=merged)


def clear_paused_state(project_name: str, paths: BoxPaths) -> None:
    """Mark the project as no longer paused. Idempotent."""
    unlink_nofollow(paths.project_paused_state(project_name), missing_ok=True)


def read_paused_state(
    project_name: str, paths: BoxPaths,
) -> dict[str, Any] | None:
    """Return the paused.json contents, or None if not paused.

    Raises StateError, naming the file, if it is unreadable or not a JSON
    object.
    """
    path = paths.project_paused_state(project_name)
    if not os.path.lexists(path):
        return None
    return read_state(path)


def render_maintenance_caddy_config(hosts: list[str]) -> str:
    """Generate a Caddyfile fragment that serves the maintenance page.

    Issues HTTP 503 with a Retry-After header for every path and method,
    serving the static HTML out of /etc/caddy/maintenance (mounted from
    /opt/boxmunge/caddy/maintenance on the host).
    """
    if not hosts:
        raise ValueError("Maintenance config requires at least one host")
    host_block = ", ".join(hosts)
    return (
        f"{host_block} {{\n"
        f"  handle {{\n"
        f"    header Retry-After 3600\n"
        # Nothing may keep the page once the project resumes.
        f"    header Cache-Control no-store\n"
        f"    root * /etc/caddy/maintenance\n"
        f"    rewrite * /index.html\n"
        # file_server only accepts GET/HEAD; keep HEAD's bodyless response.
        f"    @maintenance_body not method GET HEAD\n"
        f"    method @maintenance_body GET\n"
        f"    file_server {{\n"
        f"      status 503\n"
        # Even /index.html/ must serve the page without a redirect.
        f"      disable_canonical_uris\n"
        f"    }}\n"
        f"  }}\n"
        f"}}\n"
    )
