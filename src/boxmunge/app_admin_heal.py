# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts a failed boxmunge-app-admin.service, a few times.

The unit restores the app admin socket directories after a reboot. Each tick
resets and starts it again; success is the unit coming up, so a start that
fails leaves it failed (and counts as a try). The tries are bounded
(heal_tries, unit_heal). A unit the owner disabled (ui disable) is never touched. The
worker socket is worker_heal's, the gate API socket gate_socket_heal's.
"""
from __future__ import annotations

from boxmunge import unit_heal
from boxmunge.heal_tries import Tries
from boxmunge.userns.daemon_ctl import _systemctl

TRIES = Tries("app-admin-heal.json", "app admin heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up


def fault(states) -> bool:
    """The unit failed and is enabled. Run as root."""
    from boxmunge.health_checks.app_admin import UNIT
    return unit_heal.fault(UNIT, states, _systemctl)


def heal(paths, *, show=None) -> None:
    """One tick's attempt. Run as root."""
    from boxmunge.health_checks.app_admin import UNIT, unit_state
    unit_heal.heal_unit(paths, UNIT, TRIES, show or unit_state, _systemctl, "app-admin-heal", "App admin repair")
