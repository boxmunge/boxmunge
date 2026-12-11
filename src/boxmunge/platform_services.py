# SPDX-License-Identifier: Apache-2.0
"""Refresh long-lived platform services after each slot apply."""
import re

from boxmunge.plugin_artifact import docker
from boxmunge.userns.daemon_ctl import ControlError, _systemctl


def restart(paths, *, tolerate_ui_failure=False):
    result = _systemctl("list-units", "--all", "--plain", "--no-legend", "boxmunge-apid@*.service")
    if result.returncode:
        raise ControlError("Cannot list plugin API services. Inspect systemctl over SSH.")
    instances = [line.split()[0] for line in result.stdout.splitlines()
                 if line.split() and re.fullmatch(r"boxmunge-apid@[0-9]+\.service", line.split()[0])]
    result = _systemctl("try-restart", "boxmunge-apid-worker.service", "boxmunge-apid-gate.service", *instances)
    if result.returncode:
        raise ControlError("Cannot restart platform API services on the applied code. Inspect their journals over SSH.")
    if _systemctl("is-enabled", "--quiet", "boxmunge-gate.service").returncode == 0:
        docker("compose", "-p", "boxmunge-gate", "-f", str(paths.root / "gate" / "compose.yml"),
               "up", "-d", "--build", "--force-recreate")
    if tolerate_ui_failure:
        from boxmunge.plugin_report import republish_after_upgrade
        republish_after_upgrade(paths)
    else:
        from boxmunge.plugin_host import republish_ui_sites
        republish_ui_sites(paths)
