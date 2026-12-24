# SPDX-License-Identifier: Apache-2.0
"""One alert for a failure a scheduled rehearsal found, and one notice when a
rehearsal passes again. The alert is sent again only until a channel takes it."""
from __future__ import annotations

from typing import Any

from boxmunge.notify import notify
from boxmunge.paths import BoxPaths
from boxmunge.recovery import MISSING, PASSED, evidence

COMPONENT = "rehearse"


def tell(paths: BoxPaths, project: str, record: dict[str, Any],
         before: dict[str, Any] | None) -> None:
    """`before`: the failure that stood when the run began. The caller holds
    the run lock."""
    failure = record.get("failure")
    if failure and not failure["alerted"]:
        title = ("Off-site backup missing" if failure["outcome"] == MISSING
                 else "Backup did not pass its rehearsal")
        body = (f"{project}: {failure['reason']}. The backup was tried in a separate copy with "
                f"no way out; the live project was not touched. "
                f"Run `boxmunge rehearse {project}` to try again.")
        if notify(paths, f"{title}: {project}", body, component=COMPONENT, project=project,
                  priority=1):
            evidence.alerted(paths, project)
    elif before and before["alerted"] and record["last"]["outcome"] == PASSED:
        notify(paths, f"Backup rehearsal passes again: {project}",
               f"{project}: {record['last']['reason']}.", component=COMPONENT, project=project)
