# SPDX-License-Identifier: Apache-2.0
"""One bounded repair of a failed, enabled systemd unit (the shared step of
app_admin_heal and gate_socket_heal). Each tick resets and starts the unit; success is
the unit coming up, so a start that fails leaves it failed and counts as a try. After
MAX_TRIES failures in a row (per release, heal_tries) it stops. A unit the owner
disabled is never touched. Run as root."""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.heal_tries import MAX_TRIES, Tries
from boxmunge.log import log_warning


def fault(unit: str, states: dict, systemctl: Callable, down: tuple[str, ...] = ("failed",)) -> bool:
    """The unit is in one of the `down` states (failed by default) and is enabled."""
    return (states.get(unit, {}).get("ActiveState") in down
            and systemctl("is-enabled", "--quiet", unit).returncode == 0)


def heal_unit(paths, unit: str, tries: Tries, show: Callable[[], dict], systemctl: Callable, tag: str, what: str,
              down: tuple[str, ...] = ("failed",)) -> None:
    """One tick's attempt. `what` names the repair in the log ("App admin repair")."""
    count = tries.failures(paths)
    if not fault(unit, show(), systemctl, down):
        if count:
            tries.record(paths, 0)
        return
    if count >= MAX_TRIES:
        return
    systemctl("reset-failed", unit)
    if systemctl("start", unit).returncode:
        problem = f"Cannot start {unit}."
    elif show().get(unit, {}).get("ActiveState") in down:
        problem = f"{unit} is still down after the start."
    else:
        tries.record(paths, 0)
        return
    tries.record(paths, count + 1)
    log_warning(tag, f"{what} {count + 1} of {MAX_TRIES} failed. {problem} Inspect journalctl -u {unit}.", paths)
