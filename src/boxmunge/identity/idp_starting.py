# SPDX-License-Identifier: Apache-2.0
"""Waiting for an identity service that answers before its start-up work is done (contract v2 §9.1).

After a start-up that was cut short, the next one binds the admin socket first and
finishes its work on the stores afterwards. Until then every realm is `starting` and any
op that needs a store is refused with `admin_starting`, having changed nothing. So an
answer from the socket doesn't mean the service is ready: everything that acts on it soon
after a start waits here. An identity service that never says `starting` costs no wait
and no extra call.

Later, one realm can be `starting` by itself, without the instance warning `admin_starting`:
the service could not read its store steadily, and tries again at the next op (§6.16).
Normally that passes at once. If it lasts, it must not hold up the other realms, or the
restore that repairs this one: it is waited for only briefly, and by a client's op only
when the op is about that realm. A forward image switch needs every realm's snapshot, so
it alone waits as long for a realm as for the service.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer

STARTING = "starting"               # the realm state
ADMIN_STARTING = "admin_starting"   # the error code, and health's warning
# Normally it takes seconds. An image switch waits up to this long twice, before and after, besides
# up to 90 s per container for its health check each time, and the stops. The worst case of all of
# them is about 990 s, past boxmunge-idp.service's TimeoutStartSec (15 min): systemd then ends the
# start, the switch's record stays `pending`, and the journal tick or the next start finishes it
# (switch_finish).
START_UP_WAIT = 180
REALM_WAIT = 15         # for one realm that is `starting` by itself
# Visitors are answered while a realm is `starting`, unless its store still has an older schema.
STARTING_SIGN_IN = ("Sign-in to it goes on if its data is already up to date; if its data still has to be updated, "
                    "it is unavailable until then.")
LOOK = "boxmunge health shows when it is done; docker logs boxmunge-idp-admin (needs root) shows what it is doing."

sleep = time.sleep          # tests replace these two
clock = time.monotonic


class StillStarting(IdentityRefusal):
    """It still said `starting` at the deadline. Nothing was changed."""

    def __init__(self, op: str, wait: float):
        super().__init__(op, ADMIN_STARTING, None,
                         f"The identity service is still finishing its start-up work after {wait:.0f} s.",
                         f"Wait a minute, then retry. {LOOK}")

    def __str__(self) -> str:
        return f"{self.message} Fix: {self.fix}"


class StartUpStopped(IdentityRefusal):
    """It was starting, then gave no answer up to the deadline."""

    def __init__(self, op: str, cause: IdentityRefusal):
        super().__init__(op, "internal", None,
                         f"The identity service stopped answering during its start-up work ({cause.message}).",
                         "Read docker logs boxmunge-idp-admin (needs root), then boxmunge health.")

    def __str__(self) -> str:
        return f"{self.message} Fix: {self.fix}"


def service_starting(health: dict) -> bool:
    """Whether the service itself is at its start-up work (every realm waits), from `health`."""
    return any(w["code"] == ADMIN_STARTING for w in health["warnings"])


def is_starting(op: str, result: dict) -> bool:
    """Whether this answer says the start-up work isn't done, for the service or for a realm in it."""
    if op == "realm.status":
        return result["state"] == STARTING
    if op not in ("realm.list", "health"):
        return False
    return (any(row["state"] == STARTING for row in result["realms"])
            or op == "health" and service_starting(result))


def _silent(exc: IdentityRefusal) -> bool:
    return isinstance(exc, NoAnswer) or exc.op in ("connect", "exchange")


def once_started(idp: AdminClient, op: str, args: dict, *, wait: float, starting=is_starting,
                 revive: Callable[[], bool] | None = None) -> dict:
    """The answer to `op` (one that only reads) once it doesn't say `starting`. Raises StillStarting or StartUpStopped
    after `wait` seconds, and any other refusal at once. No answer is waited out too, but only
    after one that said `starting`, or with `revive` (AdminStarts.again), which says that the
    containers were started just now. It is called each time there is no answer: it starts an
    admin that ended by itself again, or raises when it may not. `internal` counts as no answer
    only after `starting`."""
    deadline, seen = clock() + wait, False
    while True:
        silent = None
        try:
            result = idp.call(op, args)
            if not starting(op, result):
                return result
            seen = True
        except IdentityRefusal as exc:
            if not (_silent(exc) and revive is not None or seen and (_silent(exc) or exc.code == "internal")):
                raise
            if revive is not None:
                revive()
            silent = exc
        if clock() >= deadline:
            if silent is None:
                raise StillStarting(op, wait)
            raise StartUpStopped(op, silent) from silent
        sleep(1)


def wait_until_started(idp: AdminClient, wait: float = START_UP_WAIT, *, realm_wait: float = REALM_WAIT,
                       about: Callable[[str], bool] = lambda realm: True,
                       revive: Callable[[], bool] | None = None) -> None:
    """Return once `health` doesn't say `starting`. Raises StillStarting (the service's own
    start-up work) or StartUpStopped. A realm that stays `starting` by itself is waited for up
    to `realm_wait`, within `wait`, and only when it is one the caller is `about`; an op on it
    is then refused by the service. A `health` that can't be had for another reason says
    nothing about starting: the caller's own next op reports it. `revive` as for once_started."""
    def waits(_op: str, health: dict) -> bool:
        return service_starting(health) or any(r["state"] == STARTING and about(r["realm"]) for r in health["realms"])
    until = clock() + wait
    try:
        health = once_started(idp, "health", {}, wait=wait, starting=lambda _, result: service_starting(result),
                              revive=revive)
        if not waits("health", health):
            return
        try:
            once_started(idp, "health", {}, wait=min(realm_wait, max(0.0, until - clock())), starting=waits,
                         revive=revive)
        except StillStarting:
            return
    except (StillStarting, StartUpStopped):
        raise
    except IdentityRefusal:
        return


@dataclass
class StartedClient:
    """An AdminClient whose ops wait for the start-up work: one that was refused with
    `admin_starting` changed nothing, so it is sent again once the work is done. A realm that
    is `starting` by itself holds up only the ops about it. Waits end at `until` (on this
    module's clock) when it is given."""
    idp: AdminClient
    until: float | None = None

    def call(self, op: str, args: dict) -> dict:
        try:
            result = self.idp.call(op, args)
        except IdentityRefusal as exc:
            if exc.code != ADMIN_STARTING:
                raise
        else:
            if not is_starting(op, result):
                return result
        wait_until_started(self.idp, START_UP_WAIT if self.until is None else max(0.0, self.until - clock()),
                           about=lambda realm: realm == args.get("realm"))
        return self.idp.call(op, args)
