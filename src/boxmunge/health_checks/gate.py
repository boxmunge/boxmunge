# SPDX-License-Identifier: Apache-2.0
"""Report an unavailable passkey gate when the UI has been set up."""
from datetime import datetime, timezone
import os
import subprocess

from boxmunge import gate_health
from boxmunge.commands.health_cmd import HealthCheck

NAME = "gate"
RECENT_RESTART = 60


def check_gate(paths, *, now=None):
    configured = (paths.config / "ui.json", paths.root / "gate" / "compose.yml",
                  paths.root / "gate" / "runtime")
    if not any(os.path.lexists(path) for path in configured):
        return HealthCheck(NAME, "skip", "UI is not set up")
    try:
        state = gate_health.inspect_state()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"could not be checked by docker inspect ({exc})"))
    if state.restarting or state.status != "running":
        what = "restarting" if state.restarting else state.status
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"is {what} after {state.restarts} restart(s)"))
    # Health is read-only: a recent start with a nonzero count indicates a restart.
    age = ((now or datetime.now(timezone.utc)) - state.started_at).total_seconds()
    if state.restarts > 0 and age < RECENT_RESTART:
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"restarted within the last {RECENT_RESTART} s "
            f"(RestartCount={state.restarts}, StartedAt={state.started_at.isoformat()})"))
    return HealthCheck(NAME, "ok", "boxmunge-gate running without a recent restart")
