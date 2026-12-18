# SPDX-License-Identifier: Apache-2.0
"""Report an unavailable passkey gate when the UI has been set up."""
import subprocess
import time

from boxmunge import gate_health, ui_config
from boxmunge.commands.health_cmd import HealthCheck

NAME = "gate"
BOOT_GRACE_SECONDS = 60


def boot_elapsed():
    """Linux's boot clock includes time spent suspended."""
    if hasattr(time, 'CLOCK_BOOTTIME'):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def check_gate(paths):
    if not ui_config.configured(paths):
        return HealthCheck(NAME, "skip", "UI is not set up")
    try:
        state = gate_health.inspect_state()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if isinstance(exc, gate_health.GateMissing) and 0 <= boot_elapsed() < BOOT_GRACE_SECONDS:
            return HealthCheck(NAME, 'skip',
                               f'boxmunge-gate starting during boot; allow up to {BOOT_GRACE_SECONDS} seconds '
                               'after boot, then rerun sudo boxmunge-server health.')
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"could not be checked by docker inspect ({exc})"))
    if state.restarting or state.status != "running":
        what = "restarting" if state.restarting else state.status
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"is {what} after {state.restarts} restart(s)"))
    # RestartCount is cumulative; a fresh start can retain an old crash count.
    return HealthCheck(NAME, "ok", "boxmunge-gate running")
