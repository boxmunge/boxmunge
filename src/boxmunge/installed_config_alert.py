# SPDX-License-Identifier: Apache-2.0
"""An installed release that breaks a compose rule added in 0.12.

0.12 refuses a read-write mount of backups/, repo/boxmunge-scripts/ or the
pre_deploy script, and any security_opt off the allowlist (audit
2026-11-30). Taking a running site down for them is not warranted: age
reads and writes only descriptors, and the plaintext of a restore lies
outside every project, so a writable backups/ steers nothing. The same
holds for 0.12's network, logging and naming rules that steer no traffic
(compose_addressing's tolerated ones, the logging rule, proxy_names'
name clashes): a release deployed before them keeps running as it ran.
What can put a name on the shared network, or take a host route, is
refused at every start instead (compose_addressing, proxy_names). So a
compose start of a release already installed goes ahead (compose_guard,
also on an earlier check's fast path): each logs an ERROR naming the
problem, and the operator gets one alert per episode; a start with none
ends the episode. A `docker start` of existing containers only logs.
What the pre_deploy hook runs is never tolerated by an operation that runs
the hook (rollback refuses it), and a deploy, stage, promote or validate
refuses every one of them until the compose file is fixed.
"""
from __future__ import annotations

from boxmunge.log import log_error
from boxmunge.name_clash import full, log_told, reworded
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
           "refused until the release is fixed. Change what each line names as it "
           "advises (a read-write mount can be mounted ':ro'), then redeploy.")
    log_told(log_error, component, [
        reworded(lambda word, problem=problem:
                 f"{project} runs a compose file 0.12 refuses: {word(problem)} {fix}")
        for problem in problems], paths, project)
    alert_once(paths, project, KIND, {"problems": sorted(map(full, problems))},
               title=f"{project}: compose.yml must be fixed before its next deploy",
               message=reworded(lambda word: "\n".join(
                   [*dict.fromkeys(map(word, problems)), fix])), component=component, priority=0)
