# SPDX-License-Identifier: Apache-2.0
"""Root's health tick starts boxmunge-gate.service again when it is enabled but down.

Stopping Docker stops the gate's unit (Requires=docker.service), but starting Docker
again does not start it, so the unit stays inactive and the sign-in site answers 502
until someone restarts it. Each tick starts it, three tries per release (heal_tries,
unit_heal). Nothing is tried, and no try is used, while the UI is not set up, during
the first minute of boot, while the unit has a start or stop in progress, while Docker
is not running, or while an upgrade or a `ui` command holds upgrade.lock. A gate that is
disabled or masked (as after `ui teardown`) is never touched; a plain `systemctl stop` is
undone by the next tick. Run as root."""
from __future__ import annotations

import subprocess
import time

from boxmunge import gate_health, ui_config, unit_heal
from boxmunge.health_checks.jobs_runner import ShowFailed, parse_show
from boxmunge.heal_tries import Tries
from boxmunge.lock_file import LockBusy, root_lock_bounded
from boxmunge.userns.daemon_ctl import _systemctl

DOCKER = "docker.service"
DOWN = ("inactive", "failed")
TRIES = Tries("gate-heal.json", "gate heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up


def unit_state() -> dict:
    try:
        done = subprocess.run(["systemctl", "show", gate_health.UNIT, DOCKER, "-p", "Id", "-p", "ActiveState",
                               "-p", "Job"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ShowFailed(str(exc)) from exc
    if done.returncode:
        raise ShowFailed(done.stderr.strip()[:300])
    return parse_show(done.stdout)


def repairable(show=unit_state) -> bool:
    """The test the repair runs on the unit: enabled and down. A unit that is active with its
    container gone, or one the owner disabled, is not repaired. Raises ShowFailed if unreadable."""
    return unit_heal.fault(gate_health.UNIT, show(), _systemctl, DOWN)


def _ready(states: dict) -> bool:
    """Docker is up and the gate has no start or stop queued or running."""
    from boxmunge.health_checks.gate import BOOT_GRACE_SECONDS, boot_elapsed
    return (boot_elapsed() >= BOOT_GRACE_SECONDS
            and states.get(DOCKER, {}).get("ActiveState") == "active"
            and not states.get(gate_health.UNIT, {}).get("Job"))


def heal(paths, *, show=unit_state) -> None:
    if not ui_config.configured(paths):
        return
    states = show()
    if not _ready(states):
        return
    try:
        # One try at the lock: an upgrade or a ui command is mid-change, and the next tick looks again.
        with root_lock_bounded(paths, paths.upgrade_lock, time.monotonic()):
            unit_heal.heal_unit(paths, gate_health.UNIT, TRIES, lambda: show(), _systemctl,
                                "gate-heal", "Gate repair", DOWN)
    except LockBusy:
        return
