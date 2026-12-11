# SPDX-License-Identifier: Apache-2.0
"""Report an unavailable passkey gate when the UI has been set up."""
import os
import subprocess

from boxmunge import gate_health
from boxmunge.commands.health_cmd import HealthCheck

NAME = "gate"


def check_gate(paths):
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
    # RestartCount is cumulative; a fresh start can retain an old crash count.
    return HealthCheck(NAME, "ok", "boxmunge-gate running")
