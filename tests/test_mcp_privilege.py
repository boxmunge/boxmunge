# SPDX-License-Identifier: Apache-2.0
"""MCP tools take the same privileged paths as the deploy shell (A-07), and
nothing a tool runs can read or write the protocol stream (A-08)."""
from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from boxmunge.mcp_server import _TOOL_DEFS
from boxmunge.shell import ALLOWED_COMMANDS

SRC = Path(__file__).resolve().parents[1] / "src"
SHIM = "/opt/boxmunge/bin/boxmunge-upgrade"


def _defn(name: str) -> dict:
    return next(d for d in _TOOL_DEFS if d["name"] == name)


class TestUpgradeTool:
    @patch("boxmunge.mcp_tools.subprocess.run")
    def test_upgrade_goes_through_the_sudo_shim(self, mock_run: MagicMock) -> None:
        from boxmunge.mcp_tools import _tool_upgrade
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="ok\n")
        result = _tool_upgrade()
        argv = mock_run.call_args[0][0]
        assert argv == ["sudo", "-n", SHIM, "auto"]
        assert mock_run.call_args[1]["stdin"] is subprocess.DEVNULL
        assert result["success"] is True
        assert result["messages"] == ["ok"]

    @patch("boxmunge.mcp_tools.subprocess.run")
    def test_upgrade_target_version(self, mock_run: MagicMock) -> None:
        from boxmunge.mcp_tools import _tool_upgrade
        mock_run.return_value = subprocess.CompletedProcess([], 1, stdout="FATAL: Refusing\n")
        result = _tool_upgrade(version="0.3.5")
        assert mock_run.call_args[0][0] == ["sudo", "-n", SHIM, "target", "0.3.5"]
        assert result["success"] is False
        assert result["exit_code"] == 1
        assert "FATAL: Refusing" in result["messages"]

    @pytest.mark.parametrize("version", ["\u0668\u0668.\u0661.\u0661", "0.3.5 auto", "0.3"])
    @patch("boxmunge.mcp_tools.subprocess.run")
    def test_upgrade_target_must_be_an_ascii_release_name(self, mock_run: MagicMock,
                                                          version: str) -> None:
        from boxmunge.mcp_tools import _tool_upgrade
        result = _tool_upgrade(version=version)
        mock_run.assert_not_called()
        assert result["success"] is False and result["exit_code"] == 2
        assert "version must be a release" in result["messages"][0]

    @patch("boxmunge.mcp_tools.subprocess.run")
    def test_upgrade_merges_stderr_into_messages(self, mock_run: MagicMock) -> None:
        from boxmunge.mcp_tools import _tool_upgrade
        mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="a\nb\n")
        _tool_upgrade()
        assert mock_run.call_args[1]["stderr"] is subprocess.STDOUT

    def test_upgrade_never_runs_in_process(self) -> None:
        from boxmunge.mcp_tools import _tool_upgrade
        with patch("boxmunge.commands.upgrade_cmd.run_upgrade") as in_process, \
             patch("boxmunge.mcp_tools.subprocess.run") as mock_run:
            mock_run.return_value = subprocess.CompletedProcess([], 0, stdout="")
            _tool_upgrade()
        in_process.assert_not_called()

    def test_upgrade_schema_offers_version_not_skip_self_test(self) -> None:
        props = _defn("upgrade")["inputSchema"]["properties"]
        assert set(props) == {"version"}


class TestUpgradeGuideAndCheckTools:
    @pytest.mark.parametrize("tool,command", [("upgrade_howto", "upgrade-howto"),
                                              ("upgrade_check", "upgrade-check")])
    @patch("boxmunge.mcp_tools.subprocess.run")
    def test_run_the_deploy_shells_command_as_a_subprocess(
            self, mock_run: MagicMock, tool: str, command: str) -> None:
        """As deploy: the command itself reaches the shim's check or guide verb."""
        from boxmunge import mcp_tools
        mock_run.return_value = subprocess.CompletedProcess([], 1, stdout="Result: BLOCKED\n")
        result = getattr(mcp_tools, f"_tool_{tool}")()
        assert mock_run.call_args[0][0] == ["boxmunge-server", command]
        assert mock_run.call_args[1]["stdin"] is subprocess.DEVNULL
        assert result["exit_code"] == 1 and result["messages"] == ["Result: BLOCKED"]
        getattr(mcp_tools, f"_tool_{tool}")(version="0.12.0", as_json=True)
        assert mock_run.call_args[0][0] == ["boxmunge-server", command, "--version",
                                            "0.12.0", "--json"]


@pytest.mark.parametrize("tool,module,func", [
    ("restore", "boxmunge.commands.restore", "run_restore"),
    ("rollback", "boxmunge.commands.rollback", "run_rollback"),
])
class TestDestructiveToolsNeedConfirm:
    def test_schema_requires_confirm(self, tool: str, module: str, func: str) -> None:
        schema = _defn(tool)["inputSchema"]
        assert "confirm" in schema["required"]
        assert schema["properties"]["confirm"]["type"] == "boolean"

    @pytest.mark.parametrize("confirm", [False, None, "true", 1])
    def test_without_confirm_true_nothing_runs(
        self, tool: str, module: str, func: str, confirm: object,
    ) -> None:
        handler = _defn(tool)["handler"]
        with patch(f"{module}.{func}") as run:
            result = handler("myapp", confirm=confirm)
        run.assert_not_called()
        assert result["success"] is False
        assert any("confirm" in m for m in result["messages"])

    def test_confirm_true_runs_with_yes(self, tool: str, module: str, func: str) -> None:
        handler = _defn(tool)["handler"]
        with patch(f"{module}.{func}") as run:
            run.return_value = 0
            result = handler("myapp", confirm=True)
        assert run.call_args[1]["yes"] is True
        assert result["success"] is True


class TestProtocolIsolation:
    def test_children_cannot_touch_the_protocol_fds(self) -> None:
        """After isolation, fd 0 is /dev/null and fd 1 is stderr, so child
        processes and stray prints never reach the MCP stream; the protocol
        keeps private duplicates of the original fds."""
        script = textwrap.dedent("""
            import os, subprocess, sys
            from boxmunge.mcp_server import isolate_protocol_streams
            proto_in, proto_out = isolate_protocol_streams()
            print("stray print")
            sys.stdout.flush()
            subprocess.run(["sh", "-c", "echo child-out; cat"])
            proto_out.write(b"PROTO:" + proto_in.readline())
            proto_out.flush()
        """)
        result = subprocess.run(
            [sys.executable, "-c", script], input=b"request-line\n",
            capture_output=True, env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"},
            timeout=30,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout == b"PROTO:request-line\n"
        assert b"child-out" in result.stderr
        assert b"stray print" in result.stderr


# The deploy-shell form each MCP tool runs: a tool missing here fails.
SHELL_FORMS: dict[str, tuple[str, list[str]]] = {
    **{tool: (tool.replace("_", "-"), []) for tool in (
        "prod_deploy", "stage", "promote", "unstage", "rollback", "check", "backup",
        "restore", "validate", "secrets", "upgrade", "upgrade_howto", "upgrade_check",
        "self_test", "health", "log", "domains", "domain", "tls_log", "status", "inbox",
        "agent_help", "project_add", "project_delete", "project_list", "handshake",
        "supply_chain")},
    "identity_realms": ("identity", ["realms"]),
    "identity_status": ("identity", ["status"]),
    "certs": ("certs", ["retry"]),
    **{f"access_{verb}": ("access", [verb]) for verb in ("whoami", "request", "requests")},
    "supply_chain_pin": ("supply-chain", ["pin"]),
    "supply_chain_unpin": ("supply-chain", ["unpin"]),
    "supply_chain_approve": ("supply-chain", ["approve"]),
    "supply_chain_trust": ("supply-chain", ["trust"]),
    "supply_chain_untrust": ("supply-chain", ["untrust"]),
}


def test_every_mcp_tool_is_an_allowlisted_shell_command() -> None:
    from boxmunge.shell import operator_only_reason
    assert {d["name"] for d in _TOOL_DEFS} == set(SHELL_FORMS)
    for tool, (command, form) in SHELL_FORMS.items():
        assert command in ALLOWED_COMMANDS, f"MCP tool {tool} has no shell command"
        assert operator_only_reason(command, form) is None, f"MCP tool {tool} is operator-only"


def test_no_action_backs_registration_or_a_manifest_path_change() -> None:
    """Choosing which manifest a project deploys is an operator decision made
    when it is registered: no API action or MCP tool reaches it."""
    from boxmunge.api.actions import build_registry
    clis = {a.cli for a in build_registry().actions()}
    assert not clis & {"add-git-project", "git-manifest"}
    assert not {d["name"] for d in _TOOL_DEFS} & {"add_git_project", "git_manifest"}
