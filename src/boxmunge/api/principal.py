# SPDX-License-Identifier: Apache-2.0
"""Who is calling, and which tiers of action they may use.

A Principal is fixed by how the caller reached boxmunge (SSH login, MCP
session, systemd unit, a plugin's socket), never by anything the caller
sends. refusal() is the grant table of the design: it says why a principal
may not use an action of a tier, or None when it may. Approvals for plugin
operate calls are checked separately, in invoke().

A session with an identity in the access file has a principal id (pid) and
the credential it logged in with. The owner's is an operator; a project key's
is a project agent, whose presets, not the action's tier, decide what it may
run (project_scope).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum

from boxmunge.access.ids import IdKind, check_id
from boxmunge.access.schema import PresetGrant


class Tier(Enum):
    OBSERVE = "observe"
    OPERATE = "operate"
    GOVERN = "govern"
    PLATFORM = "platform"

    @property
    def rank(self) -> int:
        return _TIER_ORDER.index(self)


_TIER_ORDER = (Tier.OBSERVE, Tier.OPERATE, Tier.GOVERN, Tier.PLATFORM)


class PrincipalKind(Enum):
    OPERATOR = "operator"
    AGENT = "agent"
    PROJECT_AGENT = "project-agent"
    TIMER = "timer"
    PLUGIN = "plugin"
    ASSISTANT = "assistant"
    GATE = "gate"


# The only tiers a grant can hold. govern and platform are never grantable.
GRANTABLE = frozenset({Tier.OBSERVE, Tier.OPERATE})
# An operator's route. "ssh" is the deploy user (the deploy shell, or the
# CLI run as deploy); "supervisor" is the CLI run as root by the supervisor
# account (`sudo boxmunge-server ...`: job_cmd and action_call pick it when
# running_as_root); "upgrade-shim" is the root upgrade shim.
OPERATOR_VIAS = frozenset({"ssh", "supervisor", "upgrade-shim"})
SUPERVISOR_VIA = "supervisor"
MCP_VIA = "mcp"
# The routes of a session with an identity in the access file.
OWNER_VIAS = frozenset({"ssh", MCP_VIA, SUPERVISOR_VIA})
PROJECT_AGENT_VIAS = frozenset({"ssh", MCP_VIA})
AUTO_UPDATE_TIMER = "boxmunge-auto-update"
AGENT_GOVERN_REFUSAL = "This govern action is not open to agents; the operator runs it over SSH."
_NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_CLIENT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_GRANTED_KINDS = frozenset({PrincipalKind.TIMER,
                            PrincipalKind.ASSISTANT})


@dataclass(frozen=True)
class Principal:
    """A caller. *name* is the route for an operator or a project agent, the
    self-reported client for an agent, the unit for a timer, the plugin name
    otherwise. *pid*, *credential*, *grants* and *client* belong to a session
    with an identity; *client* is a label for the audit log, never a decision."""

    kind: PrincipalKind
    name: str = ""
    grant: Tier | None = None
    pid: str | None = None
    credential: str | None = None
    grants: tuple[PresetGrant, ...] = ()
    client: str | None = None

    def __post_init__(self) -> None:
        kind = self.kind
        if self.pid is not None or kind is PrincipalKind.PROJECT_AGENT:
            self._check_identity()
            return
        if self.credential is not None or self.grants or self.client is not None:
            raise ValueError("a credential, preset grants and a client need a principal id")
        if kind is PrincipalKind.GATE:
            if self.name or self.grant is not None:
                raise ValueError("the gate principal takes no name and no grant")
            return
        if kind is PrincipalKind.OPERATOR:
            if self.name not in OPERATOR_VIAS:
                raise ValueError(f"operator route must be one of {sorted(OPERATOR_VIAS)}, "
                                 f"not {self.name!r}")
        elif kind is PrincipalKind.AGENT:
            if not _CLIENT_RE.fullmatch(self.name):
                raise ValueError(f"invalid agent client name {self.name!r}")
        elif not _NAME_RE.fullmatch(self.name):
            raise ValueError(f"invalid {kind.value} name {self.name!r}")
        needs_grant = kind in _GRANTED_KINDS
        if needs_grant and self.grant is None:
            raise ValueError(f"a {kind.value} principal needs a grant")
        if not needs_grant and self.grant is not None:
            raise ValueError(f"a {kind.value} principal takes no grant")
        if needs_grant and self.grant not in GRANTABLE:
            raise ValueError(f"{self.grant.value} cannot be granted to a {kind.value}; "
                             f"grants are observe or operate")
        if kind is PrincipalKind.ASSISTANT and self.grant is not Tier.OBSERVE:
            raise ValueError("an assistant holds observe; its operate output is a proposal")

    def _check_identity(self) -> None:
        check_id(IdKind.PRINCIPAL, self.pid, "principal")
        if self.kind is PrincipalKind.OPERATOR:
            vias = OWNER_VIAS
            if self.grants:
                raise ValueError("the owner takes no preset grants")
        elif self.kind is PrincipalKind.PROJECT_AGENT:
            vias = PROJECT_AGENT_VIAS
            if any(not isinstance(g, PresetGrant) or g.principal != self.pid for g in self.grants):
                raise ValueError("a project agent's grants must be its own preset grants")
        else:
            raise ValueError(f"a {self.kind.value} principal takes no principal id")
        if self.grant is not None:
            raise ValueError(f"a {self.kind.value} principal takes no grant")
        if self.name not in vias:
            raise ValueError(f"{self.kind.value} route must be one of {sorted(vias)}, not {self.name!r}")
        if self.credential is not None or self.name != SUPERVISOR_VIA:
            check_id(IdKind.CREDENTIAL, self.credential, "credential")
        if self.client is not None and not _CLIENT_RE.fullmatch(self.client):
            raise ValueError(f"invalid client name {self.client!r}")

    @property
    def via(self) -> str | None:
        """The route of a session with an identity; None for any other caller."""
        return self.name if self.pid is not None else None

    @property
    def id(self) -> str:
        if self.pid is not None:
            return self.pid
        if self.kind is PrincipalKind.GATE:
            return "gate"
        if self.kind is PrincipalKind.AGENT:
            return f"agent:mcp({self.name})"
        return f"{self.kind.value}:{self.name}"

    @property
    def session(self) -> dict[str, str]:
        """via, credential and client, those it has: what a job record and an
        audit line keep of a session with an identity."""
        fields = {"via": self.via, "credential": self.credential, "client": self.client}
        return {key: value for key, value in fields.items() if value is not None}

    @classmethod
    def operator(cls, via: str = "ssh") -> Principal:
        return cls(PrincipalKind.OPERATOR, via)

    @classmethod
    def owner(cls, pid: str, via: str, credential: str | None, client: str | None = None) -> Principal:
        """The owner. Only the supervisor route has no credential."""
        return cls(PrincipalKind.OPERATOR, via, pid=pid, credential=credential, client=client)

    @classmethod
    def project_agent(cls, pid: str, via: str, credential: str, grants: tuple[PresetGrant, ...],
                      client: str | None = None) -> Principal:
        return cls(PrincipalKind.PROJECT_AGENT, via, pid=pid, credential=credential,
                   grants=tuple(grants), client=client)

    @classmethod
    def agent(cls, client: str) -> Principal:
        return cls(PrincipalKind.AGENT, client)

    @classmethod
    def timer(cls, unit: str, grant: Tier) -> Principal:
        return cls(PrincipalKind.TIMER, unit, grant)

    @classmethod
    def plugin(cls, name: str) -> Principal:
        return cls(PrincipalKind.PLUGIN, name)

    @classmethod
    def assistant(cls, name: str) -> Principal:
        return cls(PrincipalKind.ASSISTANT, name, Tier.OBSERVE)

    @classmethod
    def gate(cls) -> Principal:
        return cls(PrincipalKind.GATE)


def refusal(principal: Principal, tier: Tier, *, agent_allowed: bool = False) -> str | None:
    """Why *principal* may not use an action of *tier*, or None if it may."""
    kind = principal.kind
    if kind is PrincipalKind.GATE:
        return "The gate may only read and complete pending approvals."
    if kind is PrincipalKind.OPERATOR:
        if tier is Tier.PLATFORM and principal.name != "upgrade-shim":
            return "Platform actions run only through the root upgrade shim."
        if tier is Tier.GOVERN and principal.via == MCP_VIA and not agent_allowed:
            return AGENT_GOVERN_REFUSAL
        return None
    if kind is PrincipalKind.PROJECT_AGENT:
        if tier in (Tier.GOVERN, Tier.PLATFORM):
            return f"{tier.value} actions are the owner's; a project key may not run them."
        return None
    if kind is PrincipalKind.AGENT:
        if tier is Tier.PLATFORM:
            return "Agents may not run platform actions."
        if tier is Tier.GOVERN and not agent_allowed:
            return AGENT_GOVERN_REFUSAL
        return None
    if kind is PrincipalKind.TIMER:
        if tier is Tier.GOVERN:
            return "Timers may not run govern actions."
        if tier is Tier.PLATFORM:
            if principal.name == AUTO_UPDATE_TIMER:
                return None
            return f"Only {AUTO_UPDATE_TIMER} may run platform actions."
        return _within_grant(principal, tier)
    if tier in (Tier.GOVERN, Tier.PLATFORM):
        return f"{tier.value} actions are never available to {kind.value}s."
    if kind is PrincipalKind.ASSISTANT and tier is Tier.OPERATE:
        return "Assistants propose operate actions; the operator applies the proposal."
    if kind is PrincipalKind.PLUGIN:
        return None  # Installed plugin access is resolved from root policy and consent.
    return _within_grant(principal, tier)


def _within_grant(principal: Principal, tier: Tier) -> str | None:
    assert principal.grant is not None
    if tier.rank <= principal.grant.rank:
        return None
    return f"{principal.id} is granted {principal.grant.value} only."


def supervisor_refusal(principal: Principal, action: str, params: object,
                       command: str | None = None) -> str | None:
    """Why *principal* may not run the supervisor_only *action*, or None.

    Only an operator on the supervisor route may: boxmunge-server run as
    root (`sudo boxmunge-server ...`), where it runs inline, never queued.
    An operator over the deploy shell ("ssh"), the upgrade shim and every
    other principal are refused, with the command the supervisor runs:
    *command* (the boxmunge-server command line the caller ran) when given,
    else its `job run` form.

    The boundary this draws: agents, the deploy shell and the API cannot
    make these decisions. Code already running as the deploy user is
    outside it: it holds deploy's authority, and the decision and ledger
    files are deploy-owned (govern jobs run as deploy), so it could write
    them directly. supervisor_only does not claim to stop that."""
    if principal.kind is PrincipalKind.OPERATOR and principal.name == SUPERVISOR_VIA:
        return None
    head = f"{action} is supervisor-only: run it as the supervisor account: sudo boxmunge-server"
    if command is not None:
        return f"{head} {command}"
    try:
        given = json.dumps(params, sort_keys=True)
    except (TypeError, ValueError):
        given = "<params as JSON>"
    return f"{head} job run {action} '{given}'"
