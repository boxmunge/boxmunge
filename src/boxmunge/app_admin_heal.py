# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts a failed boxmunge-app-admin.service, a few times.

The unit restores the app admin socket directories after a reboot. Each tick
resets and starts it again; success is the unit coming up, so a start that
fails leaves it failed (and counts as a try). The tries are bounded
(heal_tries). A unit the owner disabled (ui disable) is never touched. The
worker socket is worker_heal's, not this module's.
"""
from __future__ import annotations

from boxmunge.heal_tries import MAX_TRIES, Tries
from boxmunge.log import log_warning
from boxmunge.userns.daemon_ctl import _systemctl

TRIES = Tries("app-admin-heal.json", "app admin heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up


def fault(states) -> bool:
    """The unit failed and is enabled. Run as root."""
    from boxmunge.health_checks.app_admin import UNIT
    return (states.get(UNIT, {}).get("ActiveState") == "failed"
            and _systemctl("is-enabled", "--quiet", UNIT).returncode == 0)


def heal(paths, *, show=None) -> None:
    """One tick's attempt. Run as root."""
    from boxmunge.health_checks.app_admin import UNIT, unit_state
    show = show or unit_state
    count = failures(paths)
    if not fault(show()):
        if count:
            TRIES.record(paths, 0)
        return
    if count >= MAX_TRIES:
        return
    _systemctl("reset-failed", UNIT)
    if _systemctl("start", UNIT).returncode:
        problem = f"Cannot start {UNIT}."
    elif show().get(UNIT, {}).get("ActiveState") == "failed":
        problem = f"{UNIT} failed again after the start."
    else:
        TRIES.record(paths, 0)
        return
    TRIES.record(paths, count + 1)
    log_warning("app-admin-heal", f"App admin repair {count + 1} of {MAX_TRIES} failed. {problem} "
                f"Inspect journalctl -u {UNIT}.", paths)
