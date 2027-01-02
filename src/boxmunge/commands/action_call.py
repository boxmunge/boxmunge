# SPDX-License-Identifier: Apache-2.0
"""Run an observe action from the CLI or MCP, as the action API runs it.

Commands backed by an action call it through the Invoker, so the CLI, the
MCP tool and the API return the same checked result.
"""
from __future__ import annotations

import sys
from functools import partial
from typing import TYPE_CHECKING, Any, NoReturn

from boxmunge.access import caller, store
from boxmunge.access.session import SessionRefused

if TYPE_CHECKING:
    from boxmunge.api.principal import Principal
    from boxmunge.api.result import ActionError
    from boxmunge.paths import BoxPaths

EXIT_USAGE = 2


def session_principal(paths: BoxPaths) -> Principal:
    """Whoever runs this command, asked now. Prints why and exits when the
    session has no identity."""
    try:
        return caller.calling_principal(paths)
    except SessionRefused as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


def call_action(name: str, params: dict[str, Any], paths: BoxPaths,
                principal: Principal) -> dict[str, Any]:
    """The action's result data. ActionError when it refuses or fails."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.audit import AuditLog
    from boxmunge.api.host import LiveHost
    from boxmunge.api.invoke import Invoker
    invoker = Invoker(build_registry(), paths, LiveHost(paths),
                      AuditLog(paths.audit_log, create=False), access=partial(store.load_view, paths))
    return invoker.invoke(name, params, principal).data


def error_exit_code(error: ActionError) -> int:
    from boxmunge.api.result import ErrorCode
    return EXIT_USAGE if error.code is ErrorCode.INVALID_PARAMS else 1


def fail(error: ActionError) -> NoReturn:
    """Print the action's error the CLI way and exit."""
    print(f"ERROR: {error.message}", file=sys.stderr)
    for violation in (error.details or {}).get("violations", []):
        print(f"  {violation}", file=sys.stderr)
    sys.exit(error_exit_code(error))


def agent_param_refusal(name: str, params: dict[str, Any]) -> str | None:
    """Why the action API would refuse an MCP agent *params* for action *name*
    at the tier they raise it to, or None. For the MCP tools that run the
    action's core directly rather than through invoke: the same x-tier check."""
    from boxmunge.api.actions import build_registry
    from boxmunge.api.invoke import ALL_TIERS
    from boxmunge.api.param_tiers import param_tier_refusal
    from boxmunge.api.principal import Principal
    return param_tier_refusal(build_registry().get(name), params,
                              Principal.agent("mcp-serve"), ALL_TIERS)


def forbidden_exit_code(why: str) -> int:
    """The exit code an MCP answer carries for a FORBIDDEN refusal *why*, as
    mcp_result maps an ActionError."""
    from boxmunge.api.result import ActionError, ErrorCode
    return error_exit_code(ActionError(ErrorCode.FORBIDDEN, why))


def mcp_result(name: str, params: dict[str, Any], paths: BoxPaths) -> dict[str, Any]:
    """An MCP tool's answer: the action's data, or its error as a message."""
    from boxmunge.api.result import ActionError
    try:
        data = call_action(name, params, paths, caller.mcp_principal(paths))
    except SessionRefused as e:
        return {"success": False, "exit_code": 1, "data": {}, "messages": [f"ERROR: {e}"]}
    except ActionError as e:
        return {"success": False, "exit_code": error_exit_code(e), "data": {},
                "messages": [f"ERROR: {e.message}"]}
    return {"success": True, "exit_code": 0, "data": data, "messages": []}
