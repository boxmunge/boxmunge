# SPDX-License-Identifier: Apache-2.0
"""supply_chain.pin, unpin and approve: operate jobs over the decide cores."""
from __future__ import annotations

import pytest

import boxmunge.api.actions.supply_chain_decisions as decisions
from boxmunge.api.actions import build_registry
from boxmunge.api.context import ActionContext
from boxmunge.api.job_capture import CoreFailed
from boxmunge.api.principal import Principal, Tier, refusal
from boxmunge.api.schema import validate
from tests.api.fakes import StubHost, registry_results

REGISTRY = build_registry()
NAMES = ("supply_chain.pin", "supply_chain.unpin", "supply_chain.approve")


def _ctx(paths, principal: Principal) -> ActionContext:
    return ActionContext(principal=principal, paths=paths, host=StubHost(),
                         result_schemas=registry_results, after_release=lambda f: None)


def test_actions_are_operate_jobs_with_project_lock() -> None:
    for name in NAMES:
        action = REGISTRY.get(name)
        assert (action.tier, action.job, action.locks, action.cli) == (
            Tier.OPERATE, True, ("project",), "supply-chain"), name
        # Operate, so an agent may run it (spec decision 7).
        assert refusal(Principal.agent("claude"), action.tier,
                       agent_allowed=action.agent_allowed) is None, name


@pytest.mark.parametrize("name, params, problem", [
    ("supply_chain.pin", {"project": "myapp", "reason": "hold"}, "service is required"),
    ("supply_chain.pin", {"project": "myapp", "service": "db"}, "reason is required"),
    ("supply_chain.pin", {"project": "myapp", "service": "db", "reason": "  "}, "reason is blank"),
    ("supply_chain.unpin", {"project": "myapp"}, "service is required"),
])
def test_missing_or_blank_params_are_refused(name, params, problem) -> None:
    action = REGISTRY.get(name)
    assert validate(action.params, params) == []
    assert problem in action.param_check(params)


def test_approve_takes_an_optional_service() -> None:
    action = REGISTRY.get("supply_chain.approve")
    assert action.param_check is None
    assert validate(action.params, {"project": "myapp"}) == []
    assert validate(action.params, {"project": "myapp", "service": "db"}) == []


def test_handlers_run_the_cores_as_the_principal(paths, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(decisions, "pin_locked", lambda *a: calls.append(("pin", a)) or 0)
    monkeypatch.setattr(decisions, "unpin_locked", lambda *a: calls.append(("unpin", a)) or 0)
    monkeypatch.setattr(decisions, "approve_locked",
                        lambda *a: calls.append(("approve", a)) or 0)
    agent = Principal.agent("claude")
    ctx = _ctx(paths, agent)
    for name, params in (
            ("supply_chain.pin", {"project": "myapp", "service": "db", "reason": "hold"}),
            ("supply_chain.unpin", {"project": "myapp", "service": "db"}),
            ("supply_chain.approve", {"project": "myapp"})):
        data = REGISTRY.get(name).handler(params, ctx)
        assert validate(REGISTRY.get(name).result, data,
                        result_schemas=registry_results) == []
    assert calls == [("pin", (paths, "myapp", "db", "hold", agent.id)),
                     ("unpin", (paths, "myapp", "db", agent.id)),
                     ("approve", (paths, "myapp", None, agent.id))]


def test_a_refused_decision_fails_the_job(paths, monkeypatch) -> None:
    monkeypatch.setattr(decisions, "approve_locked", lambda *a: 1)
    with pytest.raises(CoreFailed):
        REGISTRY.get("supply_chain.approve").handler(
            {"project": "myapp", "service": "db"}, _ctx(paths, Principal.operator()))
