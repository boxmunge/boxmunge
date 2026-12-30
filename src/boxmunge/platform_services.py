# SPDX-License-Identifier: Apache-2.0
"""Refresh long-lived platform services after each slot apply."""
import re
import subprocess
import sys

from boxmunge import gate_start
from boxmunge.log import log_warning
from boxmunge.userns.daemon_ctl import ControlError, _systemctl

WORKER_SOCKET, WORKER_SERVICE = "boxmunge-apid-worker.socket", "boxmunge-apid-worker.service"


def _fail(paths, message):
    log_warning("platform-services", message, paths)
    print(f"  WARNING: {message}", file=sys.stderr)


def start_worker_units(*, socket_wanted=False):
    """Reset and start the worker socket or service. Returns why it could not
    be started, or None. A socket that failed (its start limit hit through
    Wants= from the worker) is reset and started first; a socket that is
    neither active nor failed is off on purpose (the UI is not enabled) and
    stays off, unless `socket_wanted` (root's heal knows it failed earlier)."""
    if _systemctl("is-enabled", "--quiet", WORKER_SOCKET).returncode:
        return None  # the owner disabled it (ui disable); never started again from here
    if socket_wanted or _systemctl("is-failed", "--quiet", WORKER_SOCKET).returncode == 0:
        _systemctl("reset-failed", WORKER_SOCKET, WORKER_SERVICE)
        if _systemctl("start", WORKER_SOCKET).returncode:
            return (f"Cannot start {WORKER_SOCKET}, so app job workers cannot use the signing socket "
                    f"and the usage history is not recorded; the app-admin health check reports it. "
                    f"Inspect journalctl -u {WORKER_SOCKET}.")
    elif _systemctl("is-active", "--quiet", WORKER_SOCKET).returncode:
        return None
    _systemctl("reset-failed", WORKER_SERVICE)  # a start-limit-hit unit refuses start until reset
    if _systemctl("start", WORKER_SERVICE).returncode:
        return (f"Cannot start {WORKER_SERVICE}, so the usage history is not recorded until a request "
                f"starts it; the app-admin health check reports it. Inspect journalctl -u {WORKER_SERVICE}.")
    return None


def _start_stopped_worker(paths):
    """The worker records the usage history, so with its socket up it runs
    even before any request. A box upgraded from a release that started it
    on first use, or whose worker failed, gets it started here. A start that
    fails is reported in the log and on stderr; it does not fail the apply,
    since the socket starts the worker on the next request and root's health
    tick retries (worker_heal)."""
    problem = start_worker_units()
    if problem:
        _fail(paths, problem)


def _apply_identity_pin(paths):
    """The identity service on this release's pinned image, where it is enabled
    (a box without identity has nothing to do here). A different pin is an
    image switch, snapshots first (identity.service.start); Caddy is never
    restarted for it. A failure leaves the service on the image it runs, is
    logged and printed, and health reports the digest it should run; it does
    not fail the apply. After a rollback, slots.sh finds the printed line by
    its opening words (identity_left_behind) and tells the owner the reason,
    which is what stands before "To try again:".

    start() runs the containers from this process. Where the unit itself isn't
    active (the box comes back from a release without the service), the unit is
    started too, so that it stops them again and health finds it up."""
    from boxmunge.identity.host_paths import UNIT
    if _systemctl("is-enabled", "--quiet", UNIT).returncode:
        return
    from boxmunge.identity.service import start_errors, start
    from boxmunge.state import StateError
    try:
        for line in start(paths, progress=lambda text: print(f"  {text}")):
            print(f"  {line}")
    except start_errors() + (StateError,) as exc:
        _fail(paths, f"The identity service was not moved to this release's image: {exc} "
                     f"To try again: do what is named above first, then run sudo systemctl restart {UNIT}. "
                     f"The platform itself is on this release already; until then identity keeps running its "
                     f"previous image.")
        return
    _start_identity_unit(paths, UNIT)


def _start_identity_unit(paths, unit):
    if _systemctl("is-active", "--quiet", unit).returncode == 0:
        return
    _systemctl("reset-failed", unit)  # a start-limit-hit unit refuses start until reset
    try:
        failed = _systemctl("start", unit).returncode != 0
    except subprocess.TimeoutExpired:
        failed = True
    if failed:
        _fail(paths, f"The identity service's containers were started, but {unit} did not start. "
                     f"Inspect journalctl -u {unit}, then run sudo systemctl restart {unit}.")


def restart(paths, *, tolerate_ui_failure=False):
    result = _systemctl("list-units", "--all", "--plain", "--no-legend", "boxmunge-apid@*.service")
    if result.returncode:
        raise ControlError("Cannot list plugin API services. Inspect systemctl over SSH.")
    instances = [line.split()[0] for line in result.stdout.splitlines()
                 if line.split() and re.fullmatch(r"boxmunge-apid@[0-9]+\.service", line.split()[0])]
    worker_was_running = _systemctl("is-active", "--quiet", WORKER_SERVICE).returncode == 0
    result = _systemctl("try-restart", WORKER_SERVICE, "boxmunge-apid-gate.service", *instances)
    if result.returncode:
        raise ControlError("Cannot restart platform API services on the applied code. Inspect their journals over SSH.")
    if not worker_was_running:
        _start_stopped_worker(paths)
    if _systemctl("is-enabled", "--quiet", "boxmunge-gate.service").returncode == 0:
        # Whether it then stays up is the health check's question, against the
        # baseline: a gate that was failing before must not refuse the apply.
        gate_start.recreate(paths)
    _apply_identity_pin(paths)
    if tolerate_ui_failure:
        from boxmunge.plugin_report import republish_after_upgrade
        republish_after_upgrade(paths)
        from boxmunge.identity.auth_sites import sync_after_upgrade
        sync_after_upgrade(paths)
    else:
        from boxmunge.plugin_host import republish_ui_sites
        republish_ui_sites(paths)
