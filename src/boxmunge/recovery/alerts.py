# SPDX-License-Identifier: Apache-2.0
"""One alert for a failure a scheduled rehearsal found, and one notice when a
rehearsal passes again. The alert is sent again only until a channel takes it."""
from __future__ import annotations

from typing import Any

from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.recovery import PASSED, evidence, switch

COMPONENT = "rehearse"
_NOT_RESTORED = ("Backup could not be restored",
                 "The off-site backup could not be restored into a separate copy.")
_CHECKS_FAILED = ("App checks failed on the restored backup",
                  "The off-site backup was restored, but the app's checks failed in the isolated "
                  "copy it was restored into. That copy reaches nothing outside itself, so a "
                  "check that needs another service or the internet fails there.")
# By the cause of a failure: the alert's title, and what it means.
MEANS = {
    "missing": ("Off-site backup missing",
                "The off-site backup that should be there was not found."),
    "snapshot": _NOT_RESTORED, "restore": _NOT_RESTORED,
    "checks": _CHECKS_FAILED, "container": _CHECKS_FAILED,
}


def tell(paths: BoxPaths, project: str, record: dict[str, Any],
         before: dict[str, Any] | None) -> None:
    """`before`: the failure that stood when the run began. The caller holds
    the run lock."""
    failure = record.get("failure")
    if failure and not failure["alerted"]:
        title, meaning = MEANS[failure["cause"]]
        body = (f"{project}: {failure['reason']}. {meaning} The live project was not touched. "
                f"Run `boxmunge rehearse {project}` to try again.")
        if (title, meaning) == _CHECKS_FAILED:
            body += f" {switch.leave_out(project)}."
        if notify(paths, f"{title}: {project}", body, component=COMPONENT, project=project,
                  priority=1):
            evidence.alerted(paths, project)
    elif before and before["alerted"] and record["last"]["outcome"] == PASSED:
        notify(paths, f"Backup rehearsal passes again: {project}",
               f"{project}: {record['last']['reason']}.", component=COMPONENT, project=project)
