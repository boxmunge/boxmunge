# SPDX-License-Identifier: Apache-2.0
"""MCP tools offer an agent nothing the action API refuses it (SHELL-01).

Most operate tools call the run_* cores directly, not invoke, so the API's
x-tier rule (a flag that weakens a control needs govern, which no agent
has) has to hold at the MCP boundary too: no tool schema exposes an x-tier
parameter of the action behind its command, and a tool backing such an
action runs the API's own param check before its handler.
"""
from __future__ import annotations

from unittest.mock import patch

from boxmunge.api.actions import build_registry
from boxmunge.api.param_tiers import param_tiers
from boxmunge.commands.action_call import agent_param_refusal
from boxmunge.mcp_server import _TOOL_DEFS, call_tool
from tests.test_mcp_privilege import SHELL_FORMS

import pytest

pytestmark = pytest.mark.usefixtures("owner_session")


def _x_tier_params(command: str) -> set[str]:
    return {name for action in build_registry().actions() if action.cli == command
            for name in param_tiers(action.params)}


def test_no_tool_schema_exposes_an_x_tier_parameter() -> None:
    leaks = {d["name"]: sorted(set(d["inputSchema"].get("properties", {}))
                               & _x_tier_params(SHELL_FORMS[d["name"]][0]))
             for d in _TOOL_DEFS}
    assert {tool: params for tool, params in leaks.items() if params} == {}


def test_tools_backing_an_x_tier_action_name_it_for_the_param_check() -> None:
    registry = build_registry()
    for defn in _TOOL_DEFS:
        command = SHELL_FORMS[defn["name"]][0]
        if not _x_tier_params(command):
            continue
        assert "action" in defn, f"{defn['name']} runs {command} without the param check"
        assert registry.get(defn["action"]).cli == command


def test_prod_deploy_with_no_snapshot_is_refused_and_nothing_runs() -> None:
    with patch("boxmunge.commands.deploy.run_deploy") as run:
        result = call_tool("prod_deploy", {"project": "shop", "no_snapshot": True})
    run.assert_not_called()
    assert result["success"] is False
    assert "no_snapshot" in "\n".join(result["messages"])


def test_the_param_check_is_the_apis() -> None:
    why = agent_param_refusal("project.deploy", {"project": "shop", "no_snapshot": True})
    assert why is not None and "no_snapshot needs the govern tier" in why
    assert agent_param_refusal("project.deploy", {"project": "shop", "no_pull": True}) is None


def test_a_govern_param_reaching_call_tool_is_refused_before_the_handler() -> None:
    """Defence in depth: were a schema to offer one again, call_tool refuses it."""
    defn = next(d for d in _TOOL_DEFS if d["name"] == "rollback")
    schema = {**defn["inputSchema"], "properties": {
        **defn["inputSchema"]["properties"], "allow_security_regression": {"type": "string"}}}
    with patch.dict(defn, {"inputSchema": schema}), \
         patch("boxmunge.mcp_server._handler", side_effect=AssertionError("ran")):
        result = call_tool("rollback", {"project": "shop", "confirm": True,
                                        "allow_security_regression": "because"})
    from boxmunge.api.result import ActionError, ErrorCode
    from boxmunge.commands.action_call import error_exit_code
    assert result["success"] is False
    assert result["exit_code"] == error_exit_code(ActionError(ErrorCode.FORBIDDEN, "x"))
    assert "allow_security_regression needs the govern tier" in result["messages"][0]
