# SPDX-License-Identifier: Apache-2.0
"""Root's health tick restarts the identity service when one of its containers stopped.

The containers have no restart policy (identity/compose.yml): boxmunge-idp.service
is the only thing that starts them, in order. So a container that crashed stays
down until the unit runs again. Each tick, when any of the three is not running,
the unit is enabled and no start or stop of it is under way, the unit is
restarted (queued, --no-block: the restart stops and starts all three in order,
which takes longer than a tick should wait). The try counts until a later tick
finds all three running. After MAX_TRIES tries in a row (per release, heal_tries)
it stops, and the identity health row asks the owner to look. Each try is a whole start of
the unit, which itself starts an admin that ends by itself again up to its own limit
(admin_starts), so the tries here don't run out while admin still sets realms aside. A unit the owner
disabled, or the last retire stopped, is never started; nor are containers a
restore or switch is working on, or left stopped on purpose (identity.maintenance).
"""
from __future__ import annotations

from collections.abc import Callable

from boxmunge.heal_tries import MAX_TRIES, Tries
from boxmunge.identity import host_paths
from boxmunge.log import log_warning

TRIES = Tries("idp-heal.json", "identity service heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up
BUSY = ("activating", "deactivating", "reloading")


def _systemctl(*args: str):
    from boxmunge.userns.daemon_ctl import _systemctl as run
    return run(*args)


def _statuses() -> dict[str, str | None]:
    from boxmunge.identity.service import Docker
    docker = Docker()
    return {name: docker.status(name) for name in host_paths.CONTAINERS}


def stopped(statuses: dict[str, str | None]) -> list[str]:
    """The containers that are not running (missing ones included), in start order."""
    return [name for name in host_paths.CONTAINERS if statuses.get(name) != "running"]


def heal(paths, *, systemctl: Callable = _systemctl, statuses: Callable[[], dict] = _statuses) -> None:
    """One tick's attempt. Run as root. Never while a restore or an image switch has the
    containers stopped (maintenance.busy), nor after one left them stopped on purpose
    (the left-stopped marker): neither counts as a try."""
    from boxmunge.identity import maintenance
    with maintenance.try_held(paths) as free:
        # Held through the restart's queueing: no restore or switch begins between the look
        # and the restart. The restart only queues (--no-block), so the unit's own start,
        # which takes the lock blocking, runs after this lets go.
        if free and maintenance.left_stopped(paths) is None:
            _heal(paths, systemctl, statuses)


def _heal(paths, systemctl: Callable, statuses: Callable[[], dict]) -> None:
    count = TRIES.failures(paths)
    if systemctl("is-enabled", "--quiet", host_paths.UNIT).returncode:
        return
    state = systemctl("show", "--property=ActiveState", "--value", host_paths.UNIT).stdout.strip()
    if state in BUSY:
        return
    down = stopped(statuses())
    if not down:
        if count:
            TRIES.record(paths, 0)
        return
    if count >= MAX_TRIES:
        return
    TRIES.record(paths, count + 1)
    result = systemctl("restart", "--no-block", host_paths.UNIT)
    detail = (f"the restart could not be queued ({(result.stderr or '').strip()[-200:]})" if result.returncode
              else "the restart is queued")
    log_warning("identity-heal", f"Identity service restart {count + 1} of {MAX_TRIES}: {', '.join(down)} "
                f"not running; {detail}. journalctl -u {host_paths.UNIT} shows how it went.", paths)
