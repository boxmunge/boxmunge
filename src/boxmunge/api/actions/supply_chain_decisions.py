# SPDX-License-Identifier: Apache-2.0
"""The supply-chain decisions on a project's registry services, each a job
over its core (the job worker holds the project lock).

supply_chain.pin, unpin and approve (supply_chain.decide) are operate, and
an agent may run them (spec decision 7): a pin only holds a service, and
approve applies only a digest that already cleared the cooldown, so
neither weakens it. supply_chain.skip_cooldown and accept_drift
(supply_chain.decide_govern) weaken it, so they are govern and not
agent_allowed: never an MCP tool and refused to an agent (the MCP principal:
over the deploy shell an agent holding the deploy key is the operator,
"ssh", and only supervisor_only keeps these from it). They are also
supervisor_only: an operator through the deploy shell ("ssh") is refused
by invoke, the deploy shell refuses their forms early
(shell.operator_only_reason), and they are never queued. The supervisor
account runs them inline, as root, under the project lock
(`sudo boxmunge-server job run ...`), and the job worker refuses any
queued one outright. That keeps them from agents, the deploy shell and the
API; code already running as deploy has deploy's authority over the
deploy-owned decision and ledger files, and is outside this control. The
principal is the decision's actor.
"""
from __future__ import annotations

from dataclasses import replace
from typing import Any

from boxmunge.access.presets import SCOPE_PROJECT
from boxmunge.api.actions._operate import PROJECT, non_blank, operate_job, run_core
from boxmunge.api.context import ActionContext
from boxmunge.api.principal import Tier
from boxmunge.api.registry import Action, Handler
from boxmunge.api.schema import obj
from boxmunge.supply_chain.decide import approve_locked, pin_locked, unpin_locked
from boxmunge.supply_chain.decide_govern import accept_drift_locked, skip_cooldown_locked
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


def _reason_check(params: dict[str, Any]) -> str | None:
    return _required("reason")(params) or non_blank("reason")(params)


def _skip_cooldown(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: skip_cooldown_locked(
        ctx.paths, params["project"], params.get("service"), params["reason"],
        ctx.principal.id, params.get("digest")))
    return {}


def _accept_drift(params: dict[str, Any], ctx: ActionContext) -> dict[str, Any]:
    run_core("supply-chain", lambda: accept_drift_locked(
        ctx.paths, params["project"], params.get("service"), params["reason"],
        ctx.principal.id))
    return {}


def _skip_check(params: dict[str, Any]) -> str | None:
    if "digest" in params and "service" not in params:
        return "digest names one service's digest: give service too"
    return _reason_check(params)


def _govern_job(name: str, summary: str, service: str, reason: str, handler: Handler,
                *, extra: dict[str, dict[str, Any]] | None = None,
                check=_reason_check) -> Action:
    """A govern decision run as a job under the project lock, closed to agents
    and to the deploy shell's operator: only the supervisor account runs it."""
    params = {"service": {**SERVICE, "description": service},
              "reason": {**REASON, "description": reason}, **(extra or {})}
    return Action(name=name, tier=Tier.GOVERN, scope=SCOPE_PROJECT, summary=summary,
                  params=obj({"project": PROJECT, **params}, optional=tuple(params)),
                  result=NO_RESULT, handler=handler, locks=("project",), job=True,
                  cli="supply-chain", param_check=check, supervisor_only=True)


def _agent_tool(action: Action) -> Action:
    """An operate decision an agent may make, so an MCP tool (spec decision 7)."""
    return replace(action, mcp=True)


ACTIONS = (
    _agent_tool(operate_job(
        "supply_chain.pin",
        "Hold a registry service at its approved digest: a new digest waits for an "
        "approval (supply-chain pin).",
        params={"service": SERVICE, "reason": REASON}, result=NO_RESULT, handler=_pin,
        cli="supply-chain", param_check=_pin_check,
    )),
    _agent_tool(operate_job(
        "supply_chain.unpin",
        "Release a pin: the service is back under the first-seen cooldown "
        "(supply-chain unpin).",
        params={"service": SERVICE}, result=NO_RESULT, handler=_unpin,
        cli="supply-chain", param_check=_required("service"),
    )),
    _agent_tool(operate_job(
        "supply_chain.approve",
        "Apply the pending digest (soaked, waiting only for the pin) of each held service, "
        "or of the one named, with backup, health check and rollback (supply-chain approve).",
        params={"service": {**SERVICE, "description": "Approve only this held service."}},
        result=NO_RESULT, handler=_approve, cli="supply-chain",
    )),
    _govern_job(
        "supply_chain.skip_cooldown",
        "Apply now the digest the cooldown holds for a service, or for every soaking one; "
        "on a quarantined project approve it unstarted for security resume "
        "(supply-chain skip-cooldown, operator-only).",
        "Skip only this service's cooldown.", "Why the cooldown is skipped; recorded.",
        _skip_cooldown, check=_skip_check, extra={"digest": {
            "type": "string", "pattern": "^sha256:[0-9a-f]{64}$",
            "description": "Apply only if the digest the cooldown holds for the service is "
                           "this one (a compare-and-set against what was shown)."}}),
    _govern_job(
        "supply_chain.accept_drift",
        "Approve the digest a drifted service runs now, or every drifted service's, as "
        "container-update reported it (supply-chain accept-drift, operator-only).",
        "Accept only this service; refused while another service drifts too.",
        "Why the drift is accepted; recorded.", _accept_drift),
)
