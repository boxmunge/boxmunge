# SPDX-License-Identifier: Apache-2.0
"""Tests for MCP server utilities — result formatting and tool registrations."""

from unittest.mock import patch

import pytest

from tests.access_helpers import OWNER

pytestmark = pytest.mark.usefixtures("owner_session")


class TestToolRegistration:
    """Test that _tool_* wrappers correctly delegate to run_* functions."""

    def test_prod_deploy_tool_calls_run_deploy(self) -> None:
        from boxmunge.mcp_tools import _tool_prod_deploy
        with patch("boxmunge.commands.deploy.run_deploy") as mock:
            mock.return_value = 0
            result = _tool_prod_deploy("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_prod_deploy_tool_passes_all_args(self) -> None:
        from boxmunge.mcp_tools import _tool_prod_deploy
        with patch("boxmunge.commands.deploy.run_deploy") as mock:
            mock.return_value = 0
            _tool_prod_deploy("myapp", ref="v1.2", dry_run=True)
        args, kwargs = mock.call_args
        assert args[0] == "myapp"
        assert kwargs["ref"] == "v1.2"
        assert kwargs["no_snapshot"] is False
        assert kwargs["dry_run"] is True

    def test_stage_tool_calls_run_stage(self) -> None:
        from boxmunge.mcp_tools import _tool_stage
        with patch("boxmunge.commands.stage_cmd.run_stage") as mock:
            mock.return_value = 0
            result = _tool_stage("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_promote_tool_calls_run_promote(self) -> None:
        from boxmunge.mcp_tools import _tool_promote
        with patch("boxmunge.commands.promote_cmd.run_promote") as mock:
            mock.return_value = 0
            result = _tool_promote("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_unstage_tool_calls_run_unstage(self) -> None:
        from boxmunge.mcp_tools import _tool_unstage
        with patch("boxmunge.commands.unstage_cmd.run_unstage") as mock:
            mock.return_value = 0
            result = _tool_unstage("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_log_tool_returns_entries_in_data(self) -> None:
        from boxmunge.commands.log_cmd import LogRead
        from boxmunge.mcp_tools import _tool_log
        with patch("boxmunge.commands.log_cmd.query_log") as mock_query:
            mock_query.return_value = LogRead([{"ts": "2026-04-15", "level": "info", "msg": "ok"}])
            result = _tool_log()
        assert result["success"] is True
        assert len(result["data"]["entries"]) == 1

    def test_health_tool_returns_structured_data(self) -> None:
        from boxmunge.mcp_tools import _tool_health
        with patch("boxmunge.mcp_tools._run_health_checks") as mock:
            mock.return_value = (0, {"checks": [{"name": "docker", "status": "ok", "detail": ""}]})
            result = _tool_health()
        assert result["success"] is True
        assert "checks" in result["data"]

    def test_check_tool_calls_run_check(self) -> None:
        from boxmunge.mcp_tools import _tool_check
        with patch("boxmunge.commands.check.run_check") as mock:
            mock.return_value = 0
            result = _tool_check("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_backup_tool_calls_run_backup(self) -> None:
        from boxmunge.mcp_tools import _tool_backup
        with patch("boxmunge.commands.backup_cmd.run_backup") as mock:
            mock.return_value = 0
            result = _tool_backup("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_validate_tool_calls_run_validate(self) -> None:
        from boxmunge.mcp_tools import _tool_validate
        with patch("boxmunge.commands.validate.run_validate") as mock:
            mock.return_value = 0
            result = _tool_validate("myapp")
        assert result["success"] is True
        mock.assert_called_once()

    def test_project_delete_tool(self) -> None:
        from boxmunge.mcp_tools import _tool_project_delete
        with patch("boxmunge.commands.project_delete_cmd.run_project_delete") as mock:
            mock.return_value = 0
            result = _tool_project_delete("myapp", yes=True)
        assert result["success"] is True
        mock.assert_called_once()

    def test_status_tool_catches_systemexit(self) -> None:
        from boxmunge.mcp_tools import _tool_status
        with patch("boxmunge.commands.status.cmd_status") as mock:
            mock.side_effect = SystemExit(0)
            result = _tool_status()
        assert result["success"] is True
        assert result["exit_code"] == 0

    def test_failed_tool_returns_failure(self) -> None:
        from boxmunge.mcp_tools import _tool_prod_deploy
        with patch("boxmunge.commands.deploy.run_deploy") as mock:
            mock.return_value = 1
            result = _tool_prod_deploy("myapp")
        assert result["success"] is False
        assert result["exit_code"] == 1


class TestToolDefinitions:
    """Test the _TOOL_DEFS registry."""

    def test_all_tools_have_required_fields(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        for defn in _TOOL_DEFS:
            assert "name" in defn, f"Missing name in {defn}"
            assert "description" in defn, f"Missing description in {defn}"
            assert "inputSchema" in defn, f"Missing inputSchema in {defn}"
            assert "handler" in defn, f"Missing handler in {defn}"
            assert callable(defn["handler"]), f"Handler not callable for {defn['name']}"

    def test_tool_count(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        assert len(_TOOL_DEFS) == 38

    def test_unique_tool_names(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [d["name"] for d in _TOOL_DEFS]
        assert len(names) == len(set(names)), f"Duplicate tool names: {names}"

    def test_prod_deploy_tool_registered(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [t["name"] for t in _TOOL_DEFS]
        assert "prod_deploy" in names
        assert "deploy" not in names


class TestNewToolsRegistered:
    @pytest.mark.parametrize("name", ["upgrade_howto", "upgrade_check"])
    def test_mcp_lists_upgrade_howto_and_upgrade_check_with_version_and_as_json(
            self, name: str) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        defn = next(d for d in _TOOL_DEFS if d["name"] == name)
        props = defn["inputSchema"]["properties"]
        assert props == {"version": {"type": "string", "description": props["version"]["description"]},
                         "as_json": {"type": "boolean", "description": props["as_json"]["description"]}}
        assert not defn["inputSchema"].get("required")

    def test_upgrade_check_says_it_takes_minutes(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        defn = next(d for d in _TOOL_DEFS if d["name"] == "upgrade_check")
        assert "several minutes" in defn["description"]

    def test_project_add_tool_registered(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [t["name"] for t in _TOOL_DEFS]
        assert "project_add" in names

    def test_project_delete_tool_registered(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [t["name"] for t in _TOOL_DEFS]
        assert "project_delete" in names
        assert "project_remove" not in names
        assert "list_projects" not in names

    def test_project_list_tool_registered(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [t["name"] for t in _TOOL_DEFS]
        assert "project_list" in names

    def test_handshake_tool_registered(self) -> None:
        from boxmunge.mcp_server import _TOOL_DEFS
        names = [t["name"] for t in _TOOL_DEFS]
        assert "handshake" in names

    def test_stage_tool_offers_a_bundle_only(self) -> None:
        """This build refuses to stage a git project."""
        from boxmunge.mcp_server import _TOOL_DEFS
        stage = next(t for t in _TOOL_DEFS if t["name"] == "stage")
        ref = stage["inputSchema"]["properties"]["ref"]["description"]
        assert "bundle" in ref.lower() and "git" not in ref.lower()


TRUST_ARGS = {"project": "myapp", "publisher": "Example", "issuer": "https://accounts.google.com",
              "subject_regexp": "^ci@example\\.com$", "match_prefix": "ghcr.io/example/",
              "reason": "our own images", "attestation": "x" * 40}


class TestSupplyChainTools:
    """Agents get the views, pin, unpin, approve, and project trust and
    untrust; never the operator-only verbs (spec decision 7: skip-cooldown,
    accept-drift and host-wide trust)."""

    def test_mcp_has_no_govern_supply_chain_tools(self) -> None:
        from boxmunge.api.actions import build_registry
        from boxmunge.mcp_server import _TOOL_DEFS
        names = {d["name"] for d in _TOOL_DEFS}
        assert {n for n in names if n.startswith("supply_chain")} == {
            "supply_chain", "supply_chain_pin", "supply_chain_unpin", "supply_chain_approve",
            "supply_chain_trust", "supply_chain_untrust"}
        assert not {n for n in names if "cooldown" in n or "drift" in n}
        registry = build_registry()
        exposed = {a.name for a in registry.actions()
                   if a.name.startswith("supply_chain.") and a.mcp}
        assert exposed == {"supply_chain.summary", "supply_chain.project",
                           "supply_chain.pin", "supply_chain.unpin", "supply_chain.approve",
                           "supply_chain.trust", "supply_chain.untrust"}
        assert registry.get("supply_chain.trust").agent_allowed
        for name in ("supply_chain.skip_cooldown", "supply_chain.accept_drift",
                     "supply_chain.trust_host", "supply_chain.untrust_host"):
            action = registry.get(name)
            assert not action.mcp and not action.agent_allowed and action.supervisor_only

    @pytest.mark.parametrize("tool, arguments, action, params", [
        ("supply_chain_pin", {"project": "myapp", "service": "db", "reason": "hold"},
         "supply_chain.pin", {"project": "myapp", "service": "db", "reason": "hold"}),
        ("supply_chain_unpin", {"project": "myapp", "service": "db"},
         "supply_chain.unpin", {"project": "myapp", "service": "db"}),
        ("supply_chain_approve", {"project": "myapp"},
         "supply_chain.approve", {"project": "myapp"}),
        ("supply_chain_approve", {"project": "myapp", "service": "db"},
         "supply_chain.approve", {"project": "myapp", "service": "db"}),
        ("supply_chain_trust", TRUST_ARGS, "supply_chain.trust",
         {**{k: v for k, v in TRUST_ARGS.items() if k != "publisher"}, "name": "Example"}),
        ("supply_chain_trust", {**TRUST_ARGS, "source_repository": "example/app"},
         "supply_chain.trust",
         {**{k: v for k, v in TRUST_ARGS.items() if k != "publisher"}, "name": "Example",
          "source_repository": "example/app"}),
        ("supply_chain_untrust", {"project": "myapp", "id": "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"},
         "supply_chain.untrust", {"project": "myapp", "id": "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"}),
    ])
    def test_decision_tools_run_their_action_as_the_session(
            self, tool, arguments, action, params) -> None:
        from boxmunge.mcp_server import call_tool
        calls = []

        def fake(name, given, paths, principal) -> int:
            calls.append((name, given, principal.id))
            print("job x succeeded")
            return 0
        with patch("boxmunge.commands.supply_chain_decide.run_decision", fake):
            result = call_tool(tool, arguments)
        assert calls == [(action, params, OWNER)]
        assert result["success"] is True and result["messages"] == ["job x succeeded"]

    @pytest.mark.parametrize("arguments, action, params", [
        ({}, "supply_chain.summary", {}),
        ({"project": "myapp"}, "supply_chain.project", {"project": "myapp"}),
    ])
    def test_view_tool_calls_the_view_action(self, arguments, action, params) -> None:
        from boxmunge.mcp_server import call_tool
        data = {"targets": [], "counts": None, "unreadable": []}
        ok = {"success": True, "exit_code": 0, "data": data, "messages": []}
        with patch("boxmunge.commands.action_call.mcp_result", return_value=ok) as call:
            result = call_tool("supply_chain", arguments)
        assert call.call_args[0][:2] == (action, params)
        assert result["success"] is True

    def test_view_tool_fails_when_a_target_is_unreadable(self) -> None:
        from boxmunge.mcp_server import call_tool
        data = {"targets": [], "counts": None,
                "unreadable": [{"target": "myapp", "error": "ledger corrupt"}]}
        ok = {"success": True, "exit_code": 0, "data": data, "messages": []}
        with patch("boxmunge.commands.action_call.mcp_result", return_value=ok):
            result = call_tool("supply_chain", {})
        assert result["success"] is False and result["exit_code"] == 1
        assert result["messages"] == ["WARNING: myapp: ledger corrupt"]
