# SPDX-License-Identifier: Apache-2.0
"""MCP for whoever holds the key: each request asks again who is calling, and a
project key's tool runs only as far as the check allows.

The owner's tools run as they always have.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import redirect_stdout
from io import StringIO
from typing import TYPE_CHECKING, Any

from boxmunge.access import caller, secret_audit, tool_scope
from boxmunge.access.command_scope import Call, ScopeRefused
from boxmunge.access.session import SessionRefused
from boxmunge.commands.capture import capture_tool_call
from boxmunge.commands.release_seam import RELEASE_FORMS, ReleaseRefused, release_environment
from boxmunge.name_clash import full_error
from boxmunge.shell_scope import NOT_CHECKED

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.paths import BoxPaths

Result = dict[str, Any]


def refused(text: str) -> Result:
    return {"success": False, "exit_code": 1, "data": {},
            "messages": (text if text.startswith("ERROR: ") else f"ERROR: {text}").splitlines()}


def session_for(paths: BoxPaths, client: str | None) -> SessionIdentity:
    """Whoever makes this request, or SessionRefused."""
    try:
        return caller.mcp_session(paths, client)
    except SessionRefused:
        raise
    except Exception as exc:
        caller.log_for_owner(paths, f"the session could not be resolved: {type(exc).__name__}: {full_error(exc)}")
        raise SessionRefused(NOT_CHECKED) from exc


def record_no_session(paths: BoxPaths, tool: str, arguments: Mapping[str, Any] | None, client: str | None) -> None:
    """The audit line of a secret call by a key that opens no session."""
    if tool == secret_audit.COMMAND:
        given = (arguments or {}).get("args")
        words = [word for word in given if isinstance(word, str)] if isinstance(given, list) else []
        secret_audit.record_no_session(paths, words, via="mcp", client=caller.client_label(client))


def listed(paths: BoxPaths, client: str | None, names: list[str]) -> list[str]:
    """The tools of *names* this credential may call."""
    session = session_for(paths, client)
    if session.is_owner:
        return names
    allowed = tool_scope.callable_tools(session)
    return [name for name in names if name in allowed]


def run_tool(session: SessionIdentity, tool: str, arguments: Mapping[str, Any], paths: BoxPaths,
             run: Callable[[], Result]) -> Result:
    """*run* the tool as *session*, or its form for a project key."""
    with caller.acting_as(session):
        if session.is_owner:
            return run()
        try:
            call, argv = _checked(session, tool, arguments, paths)
            return _run_scoped(session, call, argv, tool, arguments, paths, run)
        except (ScopeRefused, ReleaseRefused) as exc:
            return refused(str(exc))


def _checked(session: SessionIdentity, tool: str, arguments: Mapping[str, Any],
             paths: BoxPaths) -> tuple[Call, list[str]]:
    try:
        try:
            return tool_scope.check_tool(session, tool, arguments)
        except ScopeRefused:
            raise
        except Exception as exc:
            caller.log_for_owner(paths, f"the check of {tool} for {session.principal} failed: "
                                 f"{type(exc).__name__}: {full_error(exc)}")
            raise ScopeRefused(NOT_CHECKED) from exc
    except ScopeRefused:
        if tool == secret_audit.COMMAND:
            secret_audit.record_refusal(paths, session, arguments["args"])
        raise


def _run_scoped(session: SessionIdentity, call: Call, argv: list[str], tool: str,
                arguments: Mapping[str, Any], paths: BoxPaths, run: Callable[[], Result]) -> Result:
    from boxmunge.mcp_tools import confirm_required, run_subprocess_tool
    if call.wants_help:
        return run_subprocess_tool(argv)
    if call.form in RELEASE_FORMS:
        # Its own process, so that what the check pinned holds for this release only.
        if call.form == "rollback" and (refusal := confirm_required("rollback", arguments.get("confirm"))):
            return refusal
        # This process's stdout is the protocol stream.
        with redirect_stdout(StringIO()):
            environment = release_environment(paths, call.form, call.project, argv[2:], session)
        return run_subprocess_tool(argv, env=environment)
    if tool in _VIEWS:
        return _view(session, call, tool, arguments, paths)
    if call.form in secret_audit.READS:
        return _audited(session, argv[2:], paths, run)
    return run()


def _audited(session: SessionIdentity, words: list[str], paths: BoxPaths, run: Callable[[], Result]) -> Result:
    result: Result = {}

    def read() -> int:
        result.update(run())
        return result["exit_code"]
    try:
        secret_audit.record_read(paths, session, words, read)
    except secret_audit.NotRecorded as exc:
        caller.log_for_owner(paths, f"a secret read by {session.principal}: {type(exc).__name__}: {exc}")
        return refused("the read did not finish: its line in the audit log could not be written.")
    return result


# --- the tools that list several projects, in the owner's shapes -------------

def _status(session: SessionIdentity, call: Call, arguments: Mapping[str, Any], paths: BoxPaths) -> Result:
    from boxmunge.commands.status import run_status
    return capture_tool_call(lambda: run_status(paths, as_json=True, projects=tuple(sorted(call.projects))))


def _project_list(session: SessionIdentity, call: Call, arguments: Mapping[str, Any], paths: BoxPaths) -> Result:
    return {"success": True, "exit_code": 0, "data": {"projects": sorted(call.projects)}, "messages": []}


def _inbox(session: SessionIdentity, call: Call, arguments: Mapping[str, Any], paths: BoxPaths) -> Result:
    from boxmunge.commands.inbox_cmd import run_inbox_list
    return capture_tool_call(lambda: run_inbox_list(paths, call.project, call.projects))


def _log(session: SessionIdentity, call: Call, arguments: Mapping[str, Any], paths: BoxPaths) -> Result:
    from boxmunge.commands.log_cmd import parse_since
    from boxmunge.commands.scoped_views import read_log
    from boxmunge.mcp_tools import LOG_TAIL, log_result
    since = arguments.get("since")
    if since is not None:
        try:
            parse_since(since)
        except ValueError as exc:
            return {**refused(f"log: since: {exc}"), "exit_code": 2}
    return log_result(read_log(session, call, paths, tail=arguments.get("tail", LOG_TAIL), since=since,
                               component=arguments.get("component"), level=arguments.get("level")))


_VIEWS = {"status": _status, "project_list": _project_list, "inbox": _inbox, "log": _log}
# The filtered tools that call an action as the session's principal, which narrows it.
NARROWED = frozenset({"domains", "domain", "supply_chain"})


def _view(session: SessionIdentity, call: Call, tool: str, arguments: Mapping[str, Any], paths: BoxPaths) -> Result:
    from boxmunge.commands.scoped_views import UNREADABLE
    try:
        return _VIEWS[tool](session, call, arguments, paths)
    except Exception as exc:  # noqa: BLE001 - the text may quote another project's files
        caller.log_for_owner(paths, f"{tool} for {session.principal} failed: "
                             f"{type(exc).__name__}: {full_error(exc)}")
        return refused(f"{tool}: {UNREADABLE}")
