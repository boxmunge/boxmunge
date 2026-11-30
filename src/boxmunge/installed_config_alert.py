# SPDX-License-Identifier: Apache-2.0
"""An installed release that breaks a compose rule added in 0.12.

0.12 refuses a read-write mount of backups/, repo/boxmunge-scripts/ or the
pre_deploy script, and any security_opt off the allowlist (audit
2026-11-30). Taking a running site down for them is not warranted: the
exploit path is closed elsewhere (age reads and writes descriptors only).
So a start of a release already installed goes ahead; each start logs an
ERROR naming the problem, and the operator gets one alert per episode. The
next deploy, stage or validate refuses the compose file until it is fixed.
"""
from __future__ import annotations

from boxmunge.log import log_error
from boxmunge.paths import BoxPaths
from boxmunge.project_alerts import alert_once, clear_alert

KIND = "installed-config"


def report(paths: BoxPaths, project: str, component: str, problems: list[str]) -> None:
    """Log and alert `problems` (compose_validate's tolerated list) for a
    start that goes ahead, or end the episode when there are none."""
    if not problems:
        clear_alert(paths, project, KIND)
        return
    fix = ("It was started anyway, as it was deployed before 0.12; its next deploy is "
           "refused until compose.yml is fixed. Remove the read-write mount (or mount it "
           "':ro') or the security_opt entry named, then redeploy.")
    for problem in problems:
        log_error(component, f"{project} runs a compose file 0.12 refuses: {problem} {fix}",
                  paths, project=project)
    alert_once(paths, project, KIND, {"problems": sorted(problems)},
               title=f"{project}: compose.yml must be fixed before its next deploy",
               message="\n".join(problems) + "\n" + fix, component=component, priority=0)
