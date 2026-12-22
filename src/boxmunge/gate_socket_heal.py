# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts a failed boxmunge-apid-gate.socket, a few times.

The gate container needs this socket (boxmunge-gate.service Requires= it), so a
start-limit hit on it leaves the passkey gate down until someone resets it. Each
tick resets and starts it again, three tries per release (heal_tries, unit_heal);
the app-admin row then asks the owner to look. A socket the owner disabled
(ui disable) is never touched. Run as root."""
from __future__ import annotations

from boxmunge import unit_heal
from boxmunge.heal_tries import Tries
from boxmunge.userns.daemon_ctl import _systemctl

TRIES = Tries("gate-socket-heal.json", "gate socket heal record")
failures = TRIES.failures


def heal(paths, *, show=None) -> None:
    from boxmunge.health_checks.app_admin import GATE_SOCKET, unit_state
    unit_heal.heal_unit(paths, GATE_SOCKET, TRIES, show or unit_state, _systemctl,
                        "gate-socket-heal", "Gate socket repair")
