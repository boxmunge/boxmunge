# SPDX-License-Identifier: Apache-2.0
"""Principals and the grant table: every principal kind against every tier."""
from __future__ import annotations

import pytest

from boxmunge.access.schema import PluginGrant
from boxmunge.api.principal import Principal, PrincipalKind, Tier, refusal, supervisor_refusal
from tests.access_helpers import AGENT, AGENT_KEY, OWNER, OWNER_KEY, make_document, parse_document

O, P, G, X = Tier.OBSERVE, Tier.OPERATE, Tier.GOVERN, Tier.PLATFORM

GRANTS = tuple(g for g in parse_document(make_document()).grants if g.principal == AGENT)


def project_agent(via="ssh", credential=AGENT_KEY, grants=GRANTS, client=None, pid=AGENT):
    return Principal.project_agent(pid, via, credential, grants, client)


# (principal, agent_allowed, tiers it may use)
GRANT_MATRIX = [
    (Principal.operator("ssh"), False, {O, P, G}),
    (Principal.operator("supervisor"), False, {O, P, G}),
    (Principal.operator("upgrade-shim"), False, {O, P, G, X}),
    (Principal.owner(OWNER, "ssh", OWNER_KEY), False, {O, P, G}),
    (Principal.owner(OWNER, "supervisor", None), False, {O, P, G}),
    # Over MCP the owner keeps the limits every MCP agent has.
    (Principal.owner(OWNER, "mcp", OWNER_KEY), False, {O, P}),
    (Principal.owner(OWNER, "mcp", OWNER_KEY), True, {O, P, G}),
    (project_agent(), False, {O, P}),
    (project_agent("mcp"), True, {O, P}),
    (Principal.agent("claude-code"), False, {O, P}),
    (Principal.agent("claude-code"), True, {O, P, G}),
    (Principal.timer("boxmunge-health", O), False, {O}),
    (Principal.timer("boxmunge-backup", P), False, {O, P}),
    (Principal.timer("boxmunge-auto-update", P), False, {O, P, X}),

    (Principal.plugin("webui"), False, {O, P}),
    (Principal.plugin("webui"), True, {O, P}),
    (Principal.assistant("assist"), False, {O}),
    (Principal.assistant("assist"), True, {O}),
    (Principal.gate(), False, set()),
    (Principal.gate(), True, set()),
]


def _grant_id(v) -> str:
    """A stable id: a set's order changes with the hash seed, and xdist's
    workers must all collect the same ids."""
    if isinstance(v, set):
        return "+".join(sorted(t.value for t in v)) or "none"
    return getattr(v, "id", repr(v))


@pytest.mark.parametrize("principal,agent_allowed,allowed", GRANT_MATRIX, ids=_grant_id)
@pytest.mark.parametrize("tier", list(Tier), ids=lambda t: t.value)
def test_grant_matrix(principal, agent_allowed, allowed, tier) -> None:
    why = refusal(principal, tier, agent_allowed=agent_allowed)
    if tier in allowed:
        assert why is None
    else:
        assert isinstance(why, str) and why


@pytest.mark.parametrize("tier", [Tier.GOVERN, Tier.PLATFORM])
@pytest.mark.parametrize("kind", [PrincipalKind.PLUGIN, PrincipalKind.TIMER,
                                  PrincipalKind.ASSISTANT])
def test_govern_and_platform_are_never_grantable(kind, tier) -> None:
    with pytest.raises(ValueError, match="takes no grant" if kind is PrincipalKind.PLUGIN else "cannot be granted"):
        Principal(kind, "webui", tier)


def test_assistant_cannot_hold_operate() -> None:
    with pytest.raises(ValueError, match="assistant holds observe"):
        Principal(PrincipalKind.ASSISTANT, "assist", Tier.OPERATE)


def test_ids() -> None:
    assert Principal.operator().id == "operator:ssh"
    assert Principal.agent("claude-code").id == "agent:mcp(claude-code)"
    assert Principal.timer("boxmunge-cve-scan", Tier.OBSERVE).id == "timer:boxmunge-cve-scan"
    assert Principal.plugin("webui").id == "plugin:webui"
    assert Principal.assistant("assist").id == "assistant:assist"
    assert Principal.gate().id == "gate"
    assert Principal.owner(OWNER, "ssh", OWNER_KEY).id == OWNER
    assert project_agent().id == AGENT


def test_an_identity_carries_its_route_credential_and_client() -> None:
    agent = project_agent("mcp", client="claude-code")
    assert (agent.via, agent.credential, agent.client, agent.grants) == ("mcp", AGENT_KEY, "claude-code", GRANTS)
    assert Principal.owner(OWNER, "supervisor", None).credential is None
    assert Principal.operator("ssh").via is None


def test_only_the_supervisor_route_runs_supervisor_only_actions() -> None:
    def refused(principal):
        return supervisor_refusal(principal, "project.abandon_install", {}) is not None
    assert not refused(Principal.owner(OWNER, "supervisor", None))
    assert refused(Principal.owner(OWNER, "ssh", OWNER_KEY))
    assert refused(project_agent())


@pytest.mark.parametrize("make", [
    lambda: Principal.plugin("Web UI"),
    lambda: Principal.plugin("webui\n"),
    lambda: Principal(PrincipalKind.PLUGIN, "webui", Tier.OBSERVE),
    lambda: Principal.operator("telnet"),
    lambda: Principal.agent("bad client name"),
    lambda: Principal(PrincipalKind.OPERATOR, "ssh", Tier.OBSERVE),
    lambda: Principal(PrincipalKind.GATE, "x"),
    lambda: Principal.operator("mcp"),
    lambda: Principal.owner("owner", "ssh", OWNER_KEY),
    lambda: Principal.owner(OWNER, "upgrade-shim", OWNER_KEY),
    lambda: Principal.owner(OWNER, "ssh", None),
    lambda: Principal.owner(OWNER, "mcp", None),
    lambda: Principal(PrincipalKind.OPERATOR, "ssh", pid=OWNER, credential=OWNER_KEY, grants=GRANTS),
    lambda: Principal(PrincipalKind.OPERATOR, "ssh", credential=OWNER_KEY),
    lambda: Principal(PrincipalKind.PLUGIN, "webui", pid=AGENT, credential=AGENT_KEY),
    lambda: Principal(PrincipalKind.PROJECT_AGENT, "ssh"),
    lambda: project_agent("supervisor"),
    lambda: project_agent(credential=None),
    lambda: project_agent(credential="cr_x"),
    lambda: project_agent(client="bad name"),
    lambda: project_agent(pid=OWNER),
    lambda: project_agent(grants=tuple(g for g in parse_document(make_document()).grants
                                       if isinstance(g, PluginGrant))),
])
def test_malformed_principals_are_refused(make) -> None:
    with pytest.raises(ValueError):
        make()


def test_tier_ranks_are_ordered() -> None:
    assert [t.rank for t in (O, P, G, X)] == [0, 1, 2, 3]


def test_session_fields_are_only_those_the_caller_has() -> None:
    assert project_agent(client="ci").session == {
        "via": "ssh", "credential": AGENT_KEY, "client": "ci"}
    assert Principal.owner(OWNER, "supervisor", None).session == {"via": "supervisor"}
    assert Principal.operator().session == {} == Principal.plugin("webui").session
