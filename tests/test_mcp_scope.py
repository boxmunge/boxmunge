# SPDX-License-Identifier: Apache-2.0
"""MCP with a project key: each tool answers for the key's projects or refuses,
and each request asks again who is calling."""
from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import pytest

from boxmunge import mcp_scope, mcp_server, mcp_tools
from boxmunge.access import caller, tool_scope
from boxmunge.access.command_scope import ACTION, FILTERED, FORMS, OWNER as OWNERS, SESSION, classify
from boxmunge.access.tool_scope import TOOLS, command_line
from boxmunge.commands import release_seam, scoped_views
from boxmunge.mcp_server import call_tool
from boxmunge.mcp_tool_defs import _DEFS_BY_NAME, _TOOL_DEFS
from tests.access_helpers import AGENT, AGENT_GRANT, AGENT_KEY, make_document, make_key, open_with_key, put_access

OWNER_TOOLS = {"restore", "upgrade", "upgrade_howto", "upgrade_check", "self_test", "health", "identity_realms",
               "supply_chain_trust", "project_add", "project_delete"}
READ_TOOLS = {"agent_help", "handshake", "status", "project_list", "check", "log", "domains", "domain", "tls_log",
              "identity_status", "supply_chain", "inbox", "access_whoami", "access_requests", "access_request"}
NAMES = sorted(definition["name"] for definition in _TOOL_DEFS)
# A value for each argument that is not a project.
VALUES = {"ref": "v1", "domain": "a.example.com", "since": "1h", "component": "deploy", "level": "error",
          "tail": 5, "version": "0.14.1", "topic": "deploy", "service": "web", "reason": "why", "id": "t1",
          "snapshot": "s", "args": ["list", "shop"], "publisher": "p", "issuer": "i", "subject_regexp": "s",
          "match_prefix": "m", "attestation": "a", "source_repository": "r", "change": "key", "label": "l", "public_key": "k",
          "expires": "30d", "on_project": "shop"}


@pytest.fixture
def box(paths, monkeypatch, tmp_path):
    """A box where key 2 may maintain "shop", and "blog" is someone else's."""
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: paths)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: paths)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    paths.audit_log.touch()
    put_access(paths)
    open_with_key(monkeypatch, tmp_path, 2)
    return paths


@pytest.fixture
def ran(monkeypatch):
    """Which handlers ran, and which subprocesses; none does anything."""
    calls = []
    for name, definition in _DEFS_BY_NAME.items():
        def handler(_name=name, **arguments):
            session = caller._ACTING.get()
            calls.append((_name, arguments, session.principal))
            return {"success": True, "exit_code": 0, "data": {}, "messages": []}
        monkeypatch.setitem(definition, "handler", handler)

    def run(argv, env=None):
        calls.append((argv, env))
        return {"success": True, "exit_code": 0, "data": {}, "messages": []}
    monkeypatch.setattr(mcp_tools, "run_subprocess_tool", run)
    return calls


def observe():
    document = make_document()
    document["grants"][0]["preset"] = "observe"
    return document


def arguments_for(tool, project="shop"):
    """Every argument of the tool, with *project* where it names one."""
    given = {}
    for name, spec in _DEFS_BY_NAME[tool]["inputSchema"]["properties"].items():
        if spec.get("format") == "project":
            given[name] = project
        elif spec["type"] == "boolean":
            given[name] = True
        else:
            given[name] = VALUES[name] if name != "name" else "a.example.com"
    if tool == "secrets":
        given["args"] = ["get", project, "DB_PASSWORD"]
    return given


def refused(result):
    assert result["success"] is False and result["exit_code"] != 0 and result["data"] == {}
    return "\n".join(result["messages"])


def audit(paths):
    file = paths.audit_log
    return [json.loads(line) for line in file.read_text().splitlines()] if file.exists() else []


# --- the table is complete ------------------------------------------------------

@pytest.mark.guard
def test_every_tool_is_classified():
    assert set(TOOLS) == set(NAMES), "say which command each tool stands for, in access/tool_scope.py"
    for name, tool in TOOLS.items():
        assert set(tool.forms) <= set(FORMS), name
        assert len({FORMS[form].kind for form in tool.forms}) == 1, name
        assert FORMS[tool.forms[0]].kind != ACTION, name
    assert {name for name, tool in TOOLS.items() if FORMS[tool.forms[0]].kind == OWNERS} == OWNER_TOOLS


@pytest.mark.guard
@pytest.mark.parametrize("tool", NAMES)
def test_every_argument_of_a_tool_is_seen_by_the_check(tool):
    """An argument that leaves the command line as it was would never be checked."""
    # The command always shows what `verbose` asks for.
    unseen = {"check": {"verbose"}}.get(tool, set())
    whole = arguments_for(tool)
    line = command_line(tool, whole)
    for name in set(whole) - unseen:
        changed = {**whole, name: False} if whole[name] is True else {k: v for k, v in whole.items() if k != name}
        if tool == "secrets":
            changed = {"args": ["list", "shop"]}
        assert command_line(tool, changed) != line, f"{tool}: {name}"


@pytest.mark.guard
@pytest.mark.parametrize("tool", sorted(set(NAMES) - OWNER_TOOLS))
def test_a_tools_command_line_is_read_as_its_own_form_and_project(tool):
    given = arguments_for(tool)
    call = classify(*command_line(tool, given))
    assert call.form in TOOLS[tool].forms
    if "project" in given:
        assert call.project == "shop"


@pytest.mark.guard
def test_every_tool_that_lists_several_projects_is_narrowed():
    filtered = {name for name, tool in TOOLS.items() if FORMS[tool.forms[0]].kind == FILTERED}
    assert filtered == set(mcp_scope._VIEWS) | mcp_scope.NARROWED
    assert {TOOLS[name].forms[0] for name in filtered} <= set(scoped_views.VIEWS) | scoped_views.NARROWED


# --- each tool ------------------------------------------------------------------

@pytest.mark.parametrize("tool", NAMES)
def test_a_tool_never_reaches_another_project(tool, box, ran, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: pytest.fail("a refused release was prepared"))
    given = arguments_for(tool, "blog")
    kind = FORMS[TOOLS[tool].forms[0]].kind
    if kind == OWNERS:
        assert "owner's" in refused(call_tool(tool, given)) and ran == []
    elif "blog" in str(given):
        assert "blog" in refused(call_tool(tool, given)) and ran == []
    elif kind == SESSION:
        assert call_tool(tool, given)["success"]
    else:
        assert tool in set(mcp_scope._VIEWS) | mcp_scope.NARROWED


@pytest.mark.parametrize("tool", sorted(set(NAMES) - OWNER_TOOLS - set(mcp_scope._VIEWS)))
def test_a_tool_the_key_covers_runs_as_the_keys_principal(tool, box, ran, monkeypatch):
    prepared = SimpleNamespace(refusal=None, env={"BOXMUNGE_TEST_PIN": "abc"})
    monkeypatch.setattr(release_seam, "_prepare", lambda: lambda *_args: prepared)
    given = arguments_for(tool)
    assert call_tool(tool, given)["success"]
    (seen,) = ran
    if TOOLS[tool].forms[0] in release_seam.RELEASE_FORMS:
        argv, env = seen
        command, line = command_line(tool, given)
        assert argv == ["boxmunge-server", command, *line] and env["BOXMUNGE_TEST_PIN"] == "abc"
    else:
        assert seen == (tool, given, AGENT)


@pytest.mark.parametrize("tool", NAMES)
def test_an_observe_key_runs_only_the_reads(tool, box, ran):
    put_access(box, observe())
    result = call_tool(tool, arguments_for(tool))
    if tool in READ_TOOLS:
        assert result["success"] or tool in mcp_scope._VIEWS
    else:
        refused(result)
        assert ran == []


@pytest.mark.parametrize("tool", NAMES)
def test_a_key_revoked_in_mid_session_is_refused_at_its_next_call(tool, box, ran):
    assert call_tool("handshake", {})["success"] and ran.pop()
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY, "reason": "laptop lost"})
    said = refused(call_tool(tool, arguments_for(tool)))
    assert "revoked" in said and "laptop lost" in said and ran == []


def test_a_connection_whose_key_sshd_still_lists_is_refused_once_it_is_revoked(box, ran):
    listed = box.root / "project.keys"
    listed.write_text(f"restrict {make_key(2).line}\n")
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    assert "revoked" in refused(call_tool("check", {"project": "shop"})) and ran == []


# --- the listing ----------------------------------------------------------------

def test_the_listing_holds_what_the_credential_may_call(box, monkeypatch, tmp_path):
    assert set(mcp_scope.listed(box, None, NAMES)) == set(NAMES) - OWNER_TOOLS
    put_access(box, observe())
    assert set(mcp_scope.listed(box, None, NAMES)) == READ_TOOLS
    put_access(box, None, {"kind": "grant", "id": AGENT_GRANT})
    assert set(mcp_scope.listed(box, None, NAMES)) == {
        "agent_help", "handshake", "access_whoami", "access_requests", "access_request"}
    open_with_key(monkeypatch, tmp_path, 1)
    assert mcp_scope.listed(box, None, NAMES) == NAMES


# --- failures refuse ------------------------------------------------------------

@pytest.mark.parametrize("broken", ["boxmunge.access.tool_scope.check_tool", "boxmunge.access.caller.resolve_session"])
def test_a_check_that_fails_is_a_refusal(broken, box, ran, monkeypatch):
    def fail(*_args, **_options):
        raise KeyError("internal detail")
    monkeypatch.setattr(broken, fail)
    said = refused(call_tool("check", {"project": "shop"}))
    assert "Nothing was run" in said and "internal detail" not in said and ran == []


def test_a_tool_that_is_not_in_the_table_is_refused(box, ran, monkeypatch):
    monkeypatch.setattr(tool_scope, "TOOLS", {name: tool for name, tool in TOOLS.items() if name != "check"})
    assert "owner's" in refused(call_tool("check", {"project": "shop"})) and ran == []


def test_a_release_is_refused_when_its_check_cannot_be_loaded(box, ran, monkeypatch):
    monkeypatch.setitem(sys.modules, "boxmunge.commands.release_check", None)
    for tool in ("stage", "promote", "prod_deploy"):
        assert "could not be checked" in refused(call_tool(tool, {"project": "shop"}))
    assert ran == []


def test_a_rollback_still_needs_its_confirmation(box, ran, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: pytest.fail("an unconfirmed rollback was prepared"))
    assert "confirm=true" in refused(call_tool("rollback", {"project": "shop", "confirm": False})) and ran == []


# --- who is calling -------------------------------------------------------------

@pytest.mark.parametrize("name, label", [
    ("claude-code", "claude-code"), ("Claude Code (beta)", "Claude-Code-beta-"), ("../x y", "x-y"),
    ("", None), ("\x1b[31m", "31m"), (None, None), (7, None), ("a" * 200, "a" * 64), ("___", None),
])
def test_a_clients_name_takes_the_form_a_principal_does(name, label, box):
    assert caller.client_label(name) == label
    session = mcp_scope.session_for(box, name)
    assert session.client == label and session.via == "mcp"
    assert session.principal_for_api().id == AGENT      # it refuses a client name in any other form


def test_no_identity_is_left_after_a_call(box, ran):
    call_tool("check", {"project": "shop"})
    assert caller._ACTING.get() is None


def test_the_owners_tools_run_as_they_are(box, ran, monkeypatch, tmp_path):
    open_with_key(monkeypatch, tmp_path, 1)
    monkeypatch.setattr(tool_scope, "check_tool", lambda *_args: pytest.fail("the owner's tool was scoped"))
    for tool in NAMES:
        given = {**arguments_for(tool, "blog")}
        if "action" not in _DEFS_BY_NAME[tool]:
            assert call_tool(tool, given)["success"], tool
            assert ran.pop()[0] == tool


# --- secrets --------------------------------------------------------------------

def test_secret_calls_are_audited_by_name(box, ran):
    assert call_tool("secrets", {"args": ["get", "shop", "DB_PASSWORD"]}, "Claude Code")["success"]
    assert [line["outcome"] for line in audit(box)] == ["accepted", "succeeded"]
    refused(call_tool("secrets", {"args": ["get", "blog", "DB_PASSWORD"]}, "Claude Code"))
    refused(call_tool("secrets", {"args": ["set", "--host", "DB_PASSWORD=s3cret-v4lue"]}))
    put_access(box, None, {"kind": "credential", "id": AGENT_KEY})
    refused(call_tool("secrets", {"args": ["get", "shop", "DB_PASSWORD"]}, "Claude Code"))
    lines = audit(box)
    assert [line["outcome"] for line in lines[2:]] == ["refused"] * 3
    assert {(line["principal"], line["credential"], line["via"]) for line in lines} == {(AGENT, AGENT_KEY, "mcp")}
    assert lines[0]["client"] == lines[-1]["client"] == "Claude-Code"
    assert "s3cret" not in box.audit_log.read_text()


def test_a_secret_is_not_read_when_its_audit_line_cannot_be_written(box, ran):
    box.audit_log.unlink()
    assert "audit log" in refused(call_tool("secrets", {"args": ["get", "shop", "DB_PASSWORD"]})) and ran == []


# --- the views of several projects ------------------------------------------------

def test_the_views_hold_the_keys_projects_only(box):
    from boxmunge.log import log_operation
    for project in ("shop", "blog", None):
        log_operation("deploy", f"{project or 'host'} entry", box, project=project)
    for project in ("shop", "blog"):
        (box.inbox / f"{project}-2026-01-01T000000000000.tar.gz").write_bytes(b"x")
    assert call_tool("project_list", {})["data"] == {"projects": ["shop"]}
    log = call_tool("log", {})
    assert [entry["project"] for entry in log["data"]["entries"]] == ["shop"]
    assert "host entry" not in str(log)
    for tool in ("status", "inbox"):
        result = str(call_tool(tool, {}))
        assert "shop" in result and "blog" not in result, tool


def test_a_view_that_fails_names_no_other_project(box, monkeypatch):
    def broken(*_args, **_options):
        raise ValueError("projects/blog/project.yml is broken")
    monkeypatch.setattr("boxmunge.commands.scoped_views.read_log", broken)
    assert "blog" not in refused(call_tool("log", {}))
