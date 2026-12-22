# SPDX-License-Identifier: Apache-2.0
"""Root's health tick repairs the app admin units, a few times.

Two faults used to ask the owner for sudo: boxmunge-app-admin.service failed
(its socket directories may not be restored after a reboot), and the worker
socket inactive while app keys are provisioned. Each tick resets and
restores the first, and starts the second; the tries are bounded
(heal_tries). A socket the owner disabled (ui disable) is never started.
"""
from __future__ import annotations

from boxmunge.heal_tries import MAX_TRIES, Tries
from boxmunge.log import log_warning
from boxmunge.userns.daemon_ctl import _systemctl

TRIES = Tries("app-admin-heal.json", "app admin heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up


def fault(paths, states) -> str | None:
    """'unit' (app-admin.service failed), 'socket' (inactive and enabled
    with app keys provisioned), or None. Run as root."""
    from boxmunge.health_checks.app_admin import SOCKET, UNIT, has_app_keys
    if states.get(UNIT, {}).get("ActiveState") == "failed":
        return "unit"
    if (states.get(SOCKET, {}).get("ActiveState") == "inactive" and has_app_keys(paths)
            and _systemctl("is-enabled", "--quiet", SOCKET).returncode == 0):
        return "socket"
    return None


def _repair(paths, kind) -> None:
    from boxmunge.commands.ui_app_keys import run_app_keys
    from boxmunge.health_checks.app_admin import SOCKET, UNIT
    if kind == "unit":
        _systemctl("reset-failed", UNIT)
        run_app_keys(["heal"], paths)
    elif _systemctl("start", SOCKET).returncode:
        raise RuntimeError(f"Cannot start {SOCKET}. Inspect journalctl -u {SOCKET}.")


def heal(paths, *, show=None) -> None:
    """One tick's attempt. Run as root."""
    from boxmunge.health_checks.app_admin import unit_state
    show = show or unit_state
    count = failures(paths)
    kind = fault(paths, show())
    if kind is None:
        if count:
            TRIES.record(paths, 0)
        return
    if count >= MAX_TRIES:
        return
    try:
        _repair(paths, kind)
        problem = None if fault(paths, show()) is None else "It is still faulty after the repair."
    except (OSError, ValueError, RuntimeError) as exc:
        problem = f"{type(exc).__name__}: {exc}"
    if problem is None:
        TRIES.record(paths, 0)
        return
    TRIES.record(paths, count + 1)
    log_warning("app-admin-heal", f"App admin repair {count + 1} of {MAX_TRIES} failed. {problem}", paths)
