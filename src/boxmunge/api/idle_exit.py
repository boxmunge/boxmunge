# SPDX-License-Identifier: Apache-2.0
"""An apid server that exits once nothing has used it for IDLE_EXIT seconds.

The gate and per-plugin services are socket-activated (systemd keeps the
listening socket), so a clean exit costs nothing: the next connection waits
in the socket's queue and systemd starts the service again to answer it. The
check runs on the serving thread between accepts, which is the only thread
that admits connections, so no connection is admitted after the decision;
one arriving later stays queued for the next start. An open connection (a
request, a keep-alive or an event stream) keeps the server up; the idle time
counts from the last one to close.

While HOLD exists the server does not exit. The upgrade shim creates it
before it switches releases and removes it after the new release's apply
(units.sh hold_apid_services): a service that exited in between would be
started by the next sign-in on the new code before the apply has migrated
the state it reads. A hold left behind by a killed upgrade only keeps the
services running; /run is emptied at boot, and a hold older than
HOLD_STALE is ignored (no upgrade window lasts that long).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from boxmunge.api.server import UnixHTTPServer

HOLD = Path("/run/boxmunge/apid-upgrade-hold")
HOLD_STALE = 2 * 60 * 60

# Long enough that an owner moving between pages, or a status screen polling
# every 15 s, never waits for a start; short enough that a box nobody is
# looking at gives the memory back within minutes.
IDLE_EXIT = 300.0


class _Idle(Exception):
    """Raised on the serving thread to leave serve_forever."""


class IdleExitServer(UnixHTTPServer):
    def __init__(self, *args, idle_after: float = IDLE_EXIT, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.idle_after = idle_after
        self.idled = False
        self._last_active = time.monotonic()
        self._stale_said = False

    def _request_done(self, request) -> None:
        with self._live_changed:
            super()._request_done(request)
            self._last_active = time.monotonic()

    def service_actions(self) -> None:
        super().service_actions()
        with self._live_changed:
            due = not self._live and time.monotonic() - self._last_active >= self.idle_after
        if not due:
            return
        if self._held():
            with self._live_changed:
                self._last_active = time.monotonic()
            return
        raise _Idle

    def _held(self) -> bool:
        try:
            age = time.time() - HOLD.stat().st_mtime
        except FileNotFoundError:
            return False
        if age < HOLD_STALE:
            return True
        if not self._stale_said:
            self._stale_said = True
            sys.stderr.write(f"boxmunge-apid: ignoring the upgrade hold {HOLD}: it is {age / 3600:.1f} h old, "
                             "so the upgrade that made it has ended. Remove it as root.\n")
        return False

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        try:
            super().serve_forever(poll_interval)
        except _Idle:
            self.idled = True
