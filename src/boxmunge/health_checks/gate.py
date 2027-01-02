# SPDX-License-Identifier: Apache-2.0
"""Report an unavailable passkey gate when the UI has been set up."""
import os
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
    except gate_health.GateMissing:
        if 0 <= boot_elapsed() < BOOT_GRACE_SECONDS:
            return HealthCheck(NAME, 'skip',
                               f'boxmunge-gate starting during boot; allow up to {BOOT_GRACE_SECONDS} seconds '
                               'after boot, then run health again.')
        # Stopping Docker by hand also stops the gate's unit and removes its
        # container; starting Docker again does not start the unit. Root's tick does.
        return HealthCheck(NAME, "error", _missing(paths))
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"could not be checked by docker inspect ({exc})"))
    if state.restarting or state.status != "running":
        what = "restarting" if state.restarting else state.status
        return HealthCheck(NAME, "error", gate_health.failure(
            paths, f"is {what} after {state.restarts} restart(s)"))
    # RestartCount is cumulative; a fresh start can retain an old crash count.
    return HealthCheck(NAME, "ok", "boxmunge-gate running")


def _missing(paths, *, show=None):
    """The row for a gate container that does not exist. A repair is claimed only when root's
    tick will make one (the unit is enabled and down); only root can read its tries."""
    from boxmunge import gate_heal
    from boxmunge.heal_tries import MAX_TRIES
    from boxmunge.health_checks.jobs_runner import ShowFailed
    head = f"The passkey gate container {gate_health.CONTAINER} does not exist, so UI sign-in may answer 502."
    fix = (f"Start the gate: sudo systemctl restart {gate_health.UNIT}. If it is still missing, see why with "
           f"sudo journalctl -u {gate_health.UNIT}, then run sudo boxmunge-server plugin heal.")
    try:
        states = (show or gate_heal.unit_state)()
        down = gate_heal.repairable(lambda: states)
    except ShowFailed as exc:
        return f"{head} The unit's state could not be read ({exc}). {fix}"
    if not down:
        cause = ("" if states.get(gate_health.UNIT, {}).get("ActiveState") == "active"
                 else " Stopping Docker and starting it again by hand can cause this.")
        return f"{head}{cause} {fix}"
    head += " Stopping Docker and starting it again by hand can cause this."
    if os.geteuid() != 0:
        return f"{head} Root's health check reports whether it is restarting it. {fix}"
    count = gate_heal.failures(paths)
    if count >= MAX_TRIES:
        return f"{head} Root's health check tried {count} times to start it and stopped trying. {fix}"
    return (f"{head} Root's health check is starting it again every 5 minutes "
            f"({count} of {MAX_TRIES} tries failed so far); no action is needed unless this stays for over 15 minutes.")
