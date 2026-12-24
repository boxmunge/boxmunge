# SPDX-License-Identifier: Apache-2.0
"""schedule.get: the box's scheduled jobs (backups, the security scan,
updates, the OS's own), which run now, how each last ended and when each
runs next, from root's record (boxmunge.scheduled_jobs)."""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_BOX
from boxmunge.api.actions._common import NO_PARAMS
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.schema import BOOLEAN, NULLABLE_INTEGER, NULLABLE_STRING, STRING, arr, enum, nullable, obj
from boxmunge.api.timefmt import NULLABLE_TIMESTAMP
from boxmunge.scheduled_jobs import RESULTS, STATES

JOB = obj({
    "unit": STRING, "label": STRING, "kind": enum("boxmunge", "os"), "state": enum(*STATES),
    "started_at": NULLABLE_TIMESTAMP,
    "last": nullable(obj({"started_at": NULLABLE_TIMESTAMP, "ended_at": NULLABLE_TIMESTAMP, "ok": BOOLEAN,
                          "result": enum(*RESULTS), "exit_status": NULLABLE_INTEGER})),
    "last_trigger_at": NULLABLE_TIMESTAMP, "next_at": NULLABLE_TIMESTAMP,
})
SCHEDULE = obj({"as_of": NULLABLE_TIMESTAMP, "jobs": arr(JOB), "unavailable": NULLABLE_STRING})


def _schedule_get(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    return ctx.host.schedule()


ACTIONS = (
    Action(
        name="schedule.get", tier=Tier.OBSERVE, scope=SCOPE_BOX,
        summary="The box's scheduled jobs (backups, security scan, updates, the OS's own): which run "
                "now, how each last ended and when each runs next, as of root's last five-minute check.",
        params=NO_PARAMS, result=SCHEDULE, handler=_schedule_get,
    ),
)
