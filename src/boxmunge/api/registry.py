# SPDX-License-Identifier: Apache-2.0
"""Action definitions and the registry that holds them.

An Action is defined once, here or in api/actions/, with typed parameter
and result schemas, a tier, the locks it needs, and whether it runs as a
job. Only the API daemon's catalog (GET /v1/actions) is derived from the
registry today: the CLI's command table, the deploy shell's allowlist and
the MCP tool list are still kept by hand. An Action's `cli` and `mcp`
fields are there for deriving those three. Today only `cli` is read: a
refusal for an x-tier parameter names it as the command the operator runs
over SSH (param_tiers).

A handler is a plain function (params, ctx) -> dict. It never prints and
never calls sys.exit; it raises ActionError to refuse or fail.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from boxmunge.access.presets import ACTION_SCOPES, SCOPE_PROJECT
from boxmunge.api.context import ActionContext
from boxmunge.api.param_tiers import tier_rule_problem
from boxmunge.api.project_scope import preset_refusal
from boxmunge.api.principal import Principal, PrincipalKind, Tier, refusal, supervisor_refusal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.schema import SchemaDefinitionError, check_schema, keyword_values

ACTION_NAME_RE = re.compile(r"[a-z][a-z_]*\.[a-z][a-z_]*")
LOCK_NAMES = frozenset({"project"})

Handler = Callable[[dict[str, Any], ActionContext], dict[str, Any]]
# A check across parameters that passed the schema: the message of an
# invalid_params refusal, or None when the parameters are fine.
ParamCheck = Callable[[dict[str, Any]], "str | None"]


@dataclass(frozen=True)
class Action:
    name: str
    tier: Tier
    # What it touches (access.presets): "project" takes a project, "filtered"
    # narrows its result to the caller's projects, "box" is the owner's.
    scope: str
    summary: str
    params: dict[str, Any]
    result: dict[str, Any]
    handler: Handler
    locks: tuple[str, ...] = ()
    job: bool = False
    cli: str | None = None          # the CLI/shell command this backs
    mcp: bool = False               # expose as an MCP tool
    agent_allowed: bool = False     # a govern action an agent may run
    # A govern action only the supervisor account may run, inline and never
    # queued (principal.supervisor_refusal; invoke; the job worker refuses
    # it outright). It stops agents, the deploy shell and the API, not code
    # already running as deploy.
    supervisor_only: bool = False
    param_check: ParamCheck | None = None
    # Refuses a call the project's recorded state cannot serve: (params, paths) -> why, or None.
    state_check: Callable[[dict[str, Any], Any], str | None] | None = None
    resolve: Callable[[dict[str, Any], Any], dict[str, Any]] | None = None
    risk: Risk | Callable[[dict[str, Any], Any], Risk] = Risk.HIGH
    kinds: frozenset[PrincipalKind] | None = None

    def risk_level(self, params, paths) -> Risk:
        value = self.risk(params, paths) if callable(self.risk) else self.risk
        if not isinstance(value, Risk):
            raise ValueError("Action risk definition is invalid; inspect the apid log.")
        return value

    def catalog_entry(self) -> dict[str, Any]:
        """The public description a caller sees in GET /v1/actions."""
        return {
            "name": self.name,
            "tier": self.tier.value,
            "summary": self.summary,
            "params": self.params,
            "result": self.result,
            "job": self.job,
            "risk": self.risk.value if isinstance(self.risk, Risk) else "high",
        }


class RegistryError(ValueError):
    """An action definition breaks a registry rule."""


class Registry:
    def __init__(self) -> None:
        self._actions: dict[str, Action] = {}

    def register(self, action: Action) -> None:
        name = action.name
        if not ACTION_NAME_RE.fullmatch(name):
            raise RegistryError(f"{name!r}: action names are <noun>.<verb>, lowercase")
        if name in self._actions:
            raise RegistryError(f"{name}: registered twice")
        if not isinstance(action.tier, Tier):
            raise RegistryError(f"{name}: tier must be a Tier")
        if action.scope not in ACTION_SCOPES:
            raise RegistryError(f"{name}: scope must be one of {', '.join(sorted(ACTION_SCOPES))}")
        if not isinstance(action.risk, Risk) and not callable(action.risk):
            raise RegistryError(f"{name}: risk must be a Risk")
        if action.kinds is not None and (not action.kinds or any(not isinstance(k, PrincipalKind) for k in action.kinds)):
            raise RegistryError(f"{name}: kinds must contain principal kinds")
        if not action.summary.strip():
            raise RegistryError(f"{name}: summary is empty")
        for label, schema in (("params", action.params), ("result", action.result)):
            try:
                check_schema(schema)
            except SchemaDefinitionError as e:
                raise RegistryError(f"{name}: {label} schema: {e}") from e
            if schema["type"] != "object":
                raise RegistryError(f"{name}: {label} schema must be an object")
        if keyword_values(action.params, "x-result-of-action"):
            raise RegistryError(f"{name}: a params schema may not use x-result-of-action; "
                                f"only job records in results carry it")
        tier_problem = tier_rule_problem(action)
        if tier_problem is not None:
            raise RegistryError(f"{name}: {tier_problem}")
        if action.job and True in keyword_values(action.params, "secret"):
            raise RegistryError(f"{name}: a job action may not have a secret parameter; "
                                f"its parameters are stored in the job record")
        unknown = sorted(set(action.locks) - LOCK_NAMES)
        if unknown:
            raise RegistryError(f"{name}: unknown lock(s): {', '.join(unknown)}")
        if "project" in action.locks and "project" not in action.params.get("required", []):
            raise RegistryError(f"{name}: the project lock needs a required 'project' parameter")
        if action.scope == SCOPE_PROJECT and "project" not in action.params.get("required", []):
            raise RegistryError(f"{name}: project scope needs a required 'project' parameter")
        if "project" in action.locks and action.scope != SCOPE_PROJECT:
            raise RegistryError(f"{name}: the project lock needs project scope")
        if action.agent_allowed and action.tier is not Tier.GOVERN:
            raise RegistryError(f"{name}: agent_allowed applies to govern actions only")
        if action.supervisor_only and (action.tier is not Tier.GOVERN or action.agent_allowed):
            raise RegistryError(f"{name}: supervisor_only applies to govern actions closed "
                                f"to agents only")
        self._actions[name] = action

    def get(self, name: str) -> Action:
        action = self._actions.get(name)
        if action is None:
            raise ActionError(
                ErrorCode.NOT_FOUND,
                f"Unknown action {name[:80]!r}. GET /v1/actions lists the actions "
                f"available to you.",
            )
        return action

    def actions(self) -> tuple[Action, ...]:
        return tuple(self._actions[name] for name in sorted(self._actions))

    def available_to(self, principal: Principal) -> tuple[Action, ...]:
        if principal.kind is PrincipalKind.PROJECT_AGENT:
            return tuple(a for a in self.actions() if preset_refusal(principal, a) is None)
        return tuple(
            a for a in self.actions()
            if refusal(principal, a.tier, agent_allowed=a.agent_allowed) is None
            and (a.kinds is None or principal.kind in a.kinds)
            and not (a.supervisor_only and supervisor_refusal(principal, a.name, {}))
        )
