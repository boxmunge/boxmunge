# SPDX-License-Identifier: Apache-2.0
"""MCP server for boxmunge — exposes CLI commands as MCP tools.

Runs over stdio transport (stdin/stdout = MCP protocol).
All boxmunge operational output goes to stderr.
"""

import json
import os
import sys
from typing import Any, BinaryIO, Callable

from boxmunge import mcp_scope
from boxmunge.access.session import SessionRefused
from boxmunge.mcp_args import argument_problem
from boxmunge.mcp_tool_defs import _DEFS_BY_NAME, _TOOL_DEFS
from boxmunge.mcp_tools import _get_paths
from boxmunge.safe_text import clean, clean_json
from boxmunge.version_check_notice import MCP_INSTRUCTIONS
from boxmunge.version import get_build_version, parse_version_string


def _handler(name: str) -> Callable[..., dict]:
    return _DEFS_BY_NAME[name]["handler"]


def call_tool(name: str, arguments: dict | None, client: str | None = None) -> dict:
    """Run tool `name` as whoever makes this request, asked now, after checking
    `arguments` against its schema."""
    paths = _get_paths()
    try:
        session = mcp_scope.session_for(paths, client)
    except SessionRefused as e:
        mcp_scope.record_no_session(paths, name, arguments, client)
        return mcp_scope.refused(str(e))
    defn = _DEFS_BY_NAME.get(name)
    if defn is None:
        return {"success": False, "exit_code": 1,
                "data": {}, "messages": [f"Unknown tool: {name}"]}
    arguments = {} if arguments is None else arguments
    problem = argument_problem(defn["inputSchema"], arguments, paths=paths)
    if problem:
        return {"success": False, "exit_code": 2, "data": {},
                "messages": [f"ERROR: {name}: {problem}. Call it again with "
                             f"arguments that match its input schema."]}
    if "action" in defn:
        # The tool runs the action's core, not invoke: the API's x-tier check here.
        from boxmunge.commands.action_call import agent_param_refusal, forbidden_exit_code
        why = agent_param_refusal(defn["action"], arguments)
        if why:
            code = forbidden_exit_code(why)
            return {"success": False, "exit_code": code, "data": {}, "messages": [f"ERROR: {why}"]}
    # Whatever a tool relays (container, hook or remote text included) reaches
    # the agent as plain, bounded text.
    return clean_json(mcp_scope.run_tool(session, name, arguments, paths, lambda: _handler(name)(**arguments)))


# ---------------------------------------------------------------------------
# Protocol stream isolation
# ---------------------------------------------------------------------------

def isolate_protocol_streams() -> tuple[BinaryIO, BinaryIO]:
    """Move the MCP protocol off fds 0 and 1 and return private handles to it.

    Tools run in-process and start subprocesses (docker compose, git). Any of
    them could read fd 0 or write fd 1, which are the JSON-RPC stream. After
    this call fd 0 is /dev/null and fd 1 is a copy of stderr, for this process
    and every child it starts; only the returned handles reach the client.
    """
    sys.stdout.flush()
    proto_in = os.fdopen(os.dup(0), "rb")
    proto_out = os.fdopen(os.dup(1), "wb")
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    os.close(devnull)
    os.dup2(2, 1)
    return proto_in, proto_out


async def serve_stdio(server: Any) -> None:
    """Run the MCP server over the original stdin/stdout, isolated from tools.

    mcp's stdio_server() diverts fds 0 and 1 itself, but best-effort: when it
    cannot, it serves the wire in place without saying so. Ours raises
    instead, and passing the streams explicitly skips mcp's claim, so the
    descriptors are moved once.
    """
    from io import TextIOWrapper

    import anyio
    from mcp.server.stdio import stdio_server

    proto_in, proto_out = isolate_protocol_streams()
    stdin = anyio.wrap_file(TextIOWrapper(proto_in, encoding="utf-8", errors="replace"))
    stdout = anyio.wrap_file(TextIOWrapper(proto_out, encoding="utf-8"))
    async with stdio_server(stdin=stdin, stdout=stdout) as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


# ---------------------------------------------------------------------------
# MCP server factory (requires `mcp` package)
# ---------------------------------------------------------------------------

def create_mcp_server() -> Any:
    """Create and configure the MCP server with all boxmunge tools.

    Requires the `mcp` package to be installed.
    """
    from mcp.server import Server
    from mcp.shared.exceptions import MCPError
    from mcp.types import INVALID_REQUEST, CallToolResult, ListToolsResult, TextContent, Tool

    tools = {d["name"]: Tool(name=d["name"], description=d["description"], input_schema=d["inputSchema"])
             for d in _TOOL_DEFS}

    def client_name(ctx: Any) -> str | None:
        params = ctx.session.client_params
        return params.client_info.name if params is not None else None

    async def on_list_tools(ctx: Any, params: Any) -> ListToolsResult:
        try:
            names = mcp_scope.listed(_get_paths(), client_name(ctx), list(tools))
        except SessionRefused as e:
            raise MCPError(INVALID_REQUEST, str(e)) from e
        return ListToolsResult(tools=[tools[name] for name in names])

    async def on_call_tool(ctx: Any, params: Any) -> CallToolResult:
        # A tool that raises is a tool error: the agent reads it as an
        # isError result. mcp 2 would make it a JSON-RPC error, which MCP
        # keeps for protocol failures and clients need not show the model.
        try:
            result = call_tool(params.name, params.arguments, client_name(ctx))
        except Exception as e:
            return CallToolResult(
                content=[TextContent(type="text", text=clean(str(e)) or type(e).__name__)],
                is_error=True)
        return CallToolResult(content=[TextContent(type="text",
                                                   text=json.dumps(result, default=str))])

    server = Server("boxmunge", version=parse_version_string(get_build_version())[0],
                    instructions=MCP_INSTRUCTIONS, on_list_tools=on_list_tools, on_call_tool=on_call_tool)
    _drop_tracing(server)
    return server


def _drop_tracing(server: Any) -> None:
    """Remove the OpenTelemetry middleware mcp 2 installs on every server.

    The box runs no collector and sends nothing anywhere: without it no span
    is recorded at all, whatever is later installed into the venv or set in
    OTEL_* variables, and no client trace context is read from `_meta`.
    """
    names = [type(m).__name__ for m in server.middleware]
    if names != ["OpenTelemetryMiddleware"]:
        raise RuntimeError(
            f"mcp's default server middleware is now {names}, not the tracing "
            "middleware alone: review what it does before dropping it in "
            "boxmunge.mcp_server._drop_tracing")
    server.middleware.clear()
