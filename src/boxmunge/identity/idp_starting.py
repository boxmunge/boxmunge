# SPDX-License-Identifier: Apache-2.0
"""Waiting for an identity service that answers before its start-up work is done (contract v2 §9.1).

After a start-up that was cut short, the next one binds the admin socket first and
finishes its work on the stores afterwards. Until then every realm is `starting` and any
op that needs a store is refused with `admin_starting`, having changed nothing. So an
answer from the socket doesn't mean the service is ready: everything that acts on it soon
after a start waits here. An identity service that never says `starting` costs no wait
and no extra call.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

from boxmunge.identity.admin_client import AdminClient, IdentityRefusal

STARTING = "starting"               # the realm state
ADMIN_STARTING = "admin_starting"   # the error code, and health's warning
# Normally it takes seconds. An image switch waits up to this long twice, before and after, besides
# up to 90 s per container for its health check each time, and the stops. The worst case of all of
# them is about 990 s, past boxmunge-idp.service's TimeoutStartSec (15 min): systemd then ends the
# start, the switch's record stays `pending`, and the journal tick or the next start finishes it
# (switch_finish).
START_UP_WAIT = 180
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
    """It said `starting`, then gave no answer up to the deadline."""

    def __init__(self, op: str, cause: IdentityRefusal):
        super().__init__(op, "internal", None,
                         f"The identity service stopped answering during its start-up work ({cause.message}).",
                         "Read docker logs boxmunge-idp-admin (needs root), then boxmunge health.")

    def __str__(self) -> str:
        return f"{self.message} Fix: {self.fix}"


def is_starting(op: str, result: dict) -> bool:
    """Whether this answer says the start-up work isn't done."""
    if op == "realm.status":
        return result["state"] == STARTING
    if op not in ("realm.list", "health"):
        return False
    return (any(row["state"] == STARTING for row in result["realms"])
            or op == "health" and any(w["code"] == ADMIN_STARTING for w in result["warnings"]))


def _no_answer(exc: IdentityRefusal) -> bool:
    return exc.op in ("connect", "exchange") or exc.code == "internal"


def once_started(idp: AdminClient, op: str, args: dict, *, wait: float, containers_starting: bool = False) -> dict:
    """The answer to `op` (one that only reads) once it doesn't say `starting`. Raises StillStarting or StartUpStopped
    after `wait` seconds, and any other refusal at once. No answer is waited out too, but only
    after one that said `starting`, or when the containers were started just now."""
    deadline, seen = clock() + wait, False
    while True:
        silent = None
        try:
            result = idp.call(op, args)
            if not is_starting(op, result):
                return result
            seen = True
        except IdentityRefusal as exc:
            if not (_no_answer(exc) and (seen or containers_starting)):
                raise
            silent = exc
        if clock() >= deadline:
            if silent is None:
                raise StillStarting(op, wait)
            raise (StartUpStopped(op, silent) if seen else silent) from silent
        sleep(1)


def wait_until_started(idp: AdminClient, wait: float = START_UP_WAIT) -> None:
    """Return once `health` doesn't say `starting`. Raises StillStarting or StartUpStopped. A
    `health` that can't be had for another reason says nothing about starting: the caller's
    own next op reports it."""
    try:
        once_started(idp, "health", {}, wait=wait)
    except (StillStarting, StartUpStopped):
        raise
    except IdentityRefusal:
        return


@dataclass
class StartedClient:
    """An AdminClient whose ops wait for the start-up work: one that was refused with
    `admin_starting` changed nothing, so it is sent again once the work is done. Waits end
    at `until` (on this module's clock) when it is given."""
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
        wait_until_started(self.idp, START_UP_WAIT if self.until is None else max(0.0, self.until - clock()))
        return self.idp.call(op, args)
