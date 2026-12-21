# SPDX-License-Identifier: Apache-2.0
"""Refresh long-lived platform services after each slot apply."""
import re
import sys

from boxmunge.log import log_warning
from boxmunge.plugin_artifact import docker
from boxmunge.userns.daemon_ctl import ControlError, _systemctl

WORKER_SOCKET, WORKER_SERVICE = "boxmunge-apid-worker.socket", "boxmunge-apid-worker.service"


def _fail(paths, message):
    log_warning("platform-services", message, paths)
    print(f"  WARNING: {message}", file=sys.stderr)


def _start_stopped_worker(paths):
    """The worker records the usage history, so with its socket up it runs
    even before any request. A box upgraded from a release that started it
    on first use, or whose worker failed, gets it started here. A socket that
    failed (its start limit hit through Wants= from the worker) is reset and
    started again first. A socket that is neither active nor failed is off
    on purpose (the UI is not enabled) and stays off. A start that fails is
    reported in the log and on stderr; it does not fail the apply, since the
    socket starts the worker on the next request and the app-admin health
    check warns meanwhile."""
    if _systemctl("is-failed", "--quiet", WORKER_SOCKET).returncode == 0:
        _systemctl("reset-failed", WORKER_SOCKET, WORKER_SERVICE)
        if _systemctl("start", WORKER_SOCKET).returncode:
            _fail(paths, f"Cannot start {WORKER_SOCKET}, so app job workers cannot use the signing socket "
                         f"and the usage history is not recorded; the app-admin health check reports it. "
                         f"Inspect journalctl -u {WORKER_SOCKET}.")
            return
    elif _systemctl("is-active", "--quiet", WORKER_SOCKET).returncode:
        return
    _systemctl("reset-failed", WORKER_SERVICE)  # a start-limit-hit unit refuses start until reset
    if _systemctl("start", WORKER_SERVICE).returncode:
        _fail(paths, f"Cannot start {WORKER_SERVICE}, so the usage history is not recorded until a request "
                     f"starts it; the app-admin health check reports it. Inspect journalctl -u {WORKER_SERVICE}.")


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
        docker("compose", "-p", "boxmunge-gate", "-f", str(paths.root / "gate" / "compose.yml"),
               "up", "-d", "--build", "--force-recreate")
    if tolerate_ui_failure:
        from boxmunge.plugin_report import republish_after_upgrade
        republish_after_upgrade(paths)
    else:
        from boxmunge.plugin_host import republish_ui_sites
        republish_ui_sites(paths)
