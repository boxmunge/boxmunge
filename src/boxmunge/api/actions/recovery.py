# SPDX-License-Identifier: Apache-2.0
"""project.rehearse: a project's off-site backup restored into a separate
copy, checked, and the copy removed.

It takes no project lock, so a deploy or backup never waits for it: the run
holds that lock itself, only while it copies the project's settings, and
only one rehearsal runs on a box at a time (recovery.evidence.run_lock). It
has no `resolve`: it changes nothing a plan could pin.
"""
from __future__ import annotations

from typing import Any

from boxmunge.access.presets import SCOPE_PROJECT
from boxmunge.api.actions._common import PROJECT_PARAM, deployed_project
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import platform_risk
from boxmunge.api.schema import STRING, arr, enum, obj
from boxmunge.recovery import PASSED, UnknownSnapshot, evidence
from boxmunge.recovery.run import rehearse

NAME = "project.rehearse"
CHECK = obj({"name": STRING, "detail": STRING,
             "result": enum(evidence.PASS, evidence.FAIL, evidence.NOT_RUN)})


def _rehearse(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    """The result of a pass. Any other outcome fails the job, and says which
    it was: a job that succeeded must mean the backup restored."""
    project = params["project"]
    deployed_project(ctx.paths, project)
    try:
        last = rehearse(ctx.paths, project, evidence.MANUAL,
                        snapshot=params.get("snapshot"))["last"]
    except evidence.AlreadyRunning as e:
        raise ActionError(ErrorCode.FAILED, f"Not run: {e}.") from None
    except UnknownSnapshot as e:
        raise ActionError(ErrorCode.INVALID_PARAMS, f"Not run: {e}.") from None
    if last["outcome"] != PASSED:
        outcome = last["outcome"].replace("_", " ")
        raise ActionError(ErrorCode.FAILED, f"Rehearsal {outcome}: {last['reason']}")
    return {"project": project, "snapshot": last["snapshot"]["name"],
            "coverage": last["coverage"], "checks": last["checks"],
            "not_shown": last["limitations"]}


ACTIONS = (
    Action(
        name=NAME, tier=Tier.OPERATE, scope=SCOPE_PROJECT,
        summary="Restore the project's off-site backup into a separate copy, run its checks "
                "there and remove the copy. The live project is not touched.",
        params=obj({"project": PROJECT_PARAM,
                    "snapshot": {"type": "string", "minLength": 1, "maxLength": 200,
                                 "description": "An off-site snapshot by name; the newest if "
                                                "left out (--snapshot)."}},
                   optional=("snapshot",)),
        result=obj({"project": STRING, "snapshot": STRING,
                    "coverage": enum(evidence.WITH_CHECKS, evidence.RESTORE_ONLY),
                    "checks": arr(CHECK), "not_shown": arr(STRING)}),
        handler=_rehearse, job=True, cli="rehearse",
        risk=platform_risk(NAME),
    ),
)
