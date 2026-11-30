# SPDX-License-Identifier: Apache-2.0
"""The operate supply-chain decisions: supply_chain.pin, supply_chain.unpin
and supply_chain.approve, each a job over its core in supply_chain.decide
(the job worker holds the project lock).

An agent may run all three (spec decision 7): a pin only holds a service,
and approve applies only a digest that already cleared the cooldown, so
neither weakens it. Skipping the cooldown is the operator's govern
`skip-cooldown`. The principal is the decision's actor.
"""
from __future__ import annotations

from typing import Any

from boxmunge.api.actions._operate import non_blank, operate_job, run_core
from boxmunge.api.context import ActionContext
from boxmunge.api.schema import obj
from boxmunge.supply_chain.decide import approve_locked, pin_locked, unpin_locked
from boxmunge.supply_chain.decisions import REASON_MAX

NO_RESULT = obj({})
SERVICE: dict[str, Any] = {
    "type": "string", "minLength": 1, "maxLength": 200,
    "description": "A registry service of the project.",
}
REASON: dict[str, Any] = {
    "type": "string", "minLength": 1, "maxLength": REASON_MAX,
    "description": "Why the service is held; recorded on the pin.",
}


def _required(*names: str):
    def check(params: dict[str, Any]) -> str | None:
        missing = [name for name in names if name not in params]
        return f"{missing[0]} is required" if missing else None
    return check


def _pin_check(params: dict[str, Any]) -> str | None:
    return _required("service", "reason")(params) or non_blank("reason")(params)


def _pin(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: pin_locked(
        ctx.paths, params["project"], params["service"], params["reason"],
        ctx.principal.id))
    return {}


def _unpin(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: unpin_locked(
        ctx.paths, params["project"], params["service"], ctx.principal.id))
    return {}


def _approve(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: approve_locked(
        ctx.paths, params["project"], params.get("service"), ctx.principal.id))
    return {}


ACTIONS = (
    operate_job(
        "supply_chain.pin",
        "Hold a registry service at its approved digest: a new digest waits for an "
        "approval (supply-chain pin).",
        params={"service": SERVICE, "reason": REASON}, result=NO_RESULT, handler=_pin,
        cli="supply-chain", param_check=_pin_check,
    ),
    operate_job(
        "supply_chain.unpin",
        "Release a pin: the service is back under the first-seen cooldown "
        "(supply-chain unpin).",
        params={"service": SERVICE}, result=NO_RESULT, handler=_unpin,
        cli="supply-chain", param_check=_required("service"),
    ),
    operate_job(
        "supply_chain.approve",
        "Apply the pending digest (soaked, waiting only for the pin) of each held service, "
        "or of the one named, with backup, health check and rollback (supply-chain approve).",
        params={"service": {**SERVICE, "description": "Approve only this held service."}},
        result=NO_RESULT, handler=_approve, cli="supply-chain",
    ),
)
