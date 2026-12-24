# SPDX-License-Identifier: Apache-2.0
"""Which modules start a release core, and what stands before each for a
project key. The core cannot tell a project key from the owner."""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge import mcp_server, mcp_tools
from boxmunge.access.tool_scope import TOOLS
from boxmunge.commands import release_seam
from boxmunge.commands.release_seam import PROJECT_SESSION, RELEASE_FORMS
from boxmunge.mcp_server import call_tool
from boxmunge.shell import run_command
from tests.access_helpers import AGENT, open_with_key, put_access

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
CORES = {"run_stage", "run_promote", "run_deploy", "run_rollback", "promote_locked", "deploy_locked",
         "rollback_locked", "redeploy_installed", "run_abandon"}
CHECKED = "the command itself: shell_scope and mcp_scope call release_seam before they start it"
ROUTES = {
    "commands/stage_cmd.py": CHECKED,
    "commands/promote_cmd.py": CHECKED,
    "commands/deploy.py": CHECKED + "; --abandon is an owner-only flag",
    "commands/deploy_no_bundle.py": CHECKED,
    "commands/rollback.py": CHECKED,
    "mcp_tools.py": "the owner's tools, in process; mcp_scope runs a project key's as the command, checked",
    "tui/actions.py": "`console`, the owner's",
    "commands/rebuild_bases.py": "the container updates, root's",
    "api/actions/operate_release.py": "the action API, which plans and pins its own releases",
}


@pytest.mark.guard
def test_every_route_to_a_release_core_is_known():
    found = set()
    for file in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name in CORES:
                    found.add(str(file.relative_to(SRC)))
    assert found == set(ROUTES), "say what checks a project key's release on this route"


@pytest.mark.guard
def test_the_owners_routes_are_closed_to_a_project_key():
    from boxmunge.access.command_scope import FORMS, OWNER
    from boxmunge.access.presets import FLAGS
    assert FORMS["console"].kind == OWNER
    assert "container-update" not in FORMS          # root's: no SSH session runs it
    assert "--abandon" in FLAGS["prod-deploy"].owner_only


RELEASE_TOOLS = {"stage": "stage", "promote": "promote", "prod_deploy": "prod-deploy", "rollback": "rollback"}


@pytest.fixture
def releases(paths, monkeypatch, tmp_path):
    """A project key's session where the check pins what it is asked about:
    (the checks made, the processes started with their environment)."""
    checks, started = [], []

    def prepare(_paths, form, project, args, principal):
        checks.append((form, project, principal.principal_for_api().id, principal.grant_for(project).preset))
        return SimpleNamespace(refusal=None, env={"BOXMUNGE_TEST_PIN": form})

    def run(argv, env=None, **_options):
        started.append((argv[1], env))
        return SimpleNamespace(returncode=0, stdout="")
    monkeypatch.setattr(release_seam, "_prepare", lambda: prepare)
    monkeypatch.setattr("subprocess.run", run)
    monkeypatch.setattr("boxmunge.shell.BoxPaths", lambda: paths)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: paths)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: paths)
    for core in ("stage_cmd.run_stage", "promote_cmd.run_promote", "deploy.run_deploy", "rollback.run_rollback"):
        monkeypatch.setattr(f"boxmunge.commands.{core}", lambda *_a, **_k: pytest.fail("a core ran unchecked"))
    paths.audit_log.touch()
    put_access(paths)
    open_with_key(monkeypatch, tmp_path, 2)
    return checks, started


def _is_the_checked_release(releases, form):
    checks, started = releases
    assert checks == [(form, "shop", AGENT, "maintain")]
    ((command, env),) = started
    assert command == form and env["BOXMUNGE_TEST_PIN"] == form and env[PROJECT_SESSION] == "1"


@pytest.mark.guard
def test_the_release_tools_are_the_four_forms():
    assert set(RELEASE_TOOLS.values()) == RELEASE_FORMS
    assert {name: tool.forms[0] for name, tool in TOOLS.items() if set(tool.forms) & RELEASE_FORMS} == RELEASE_TOOLS


@pytest.mark.guard
@pytest.mark.parametrize("form", sorted(RELEASE_FORMS))
def test_a_project_keys_release_command_runs_only_what_the_check_pinned(form, releases):
    assert run_command(form, ["shop", *(["--yes"] if form == "rollback" else [])]) == 0
    _is_the_checked_release(releases, form)


@pytest.mark.guard
@pytest.mark.parametrize("tool", sorted(RELEASE_TOOLS))
def test_a_project_keys_release_tool_runs_only_what_the_check_pinned(tool, releases):
    """A tool that skipped the check would start no process, or one with no
    pin; the marker makes the core refuse that one as well."""
    given = {"project": "shop"} | ({"confirm": True} if tool == "rollback" else {})
    assert call_tool(tool, given)["success"]
    _is_the_checked_release(releases, RELEASE_TOOLS[tool])


@pytest.mark.parametrize("answer", [
    SimpleNamespace(refusal=None, env={}), SimpleNamespace(refusal=None, env=None), None,
    SimpleNamespace(refusal="stage shop refused: its policy changed.", env={}),
])
def test_a_release_the_check_did_not_pin_never_starts(answer, releases, monkeypatch):
    monkeypatch.setattr(release_seam, "_prepare", lambda: lambda *_args: answer)
    for tool, form in RELEASE_TOOLS.items():
        assert not call_tool(tool, {"project": "shop"} | ({"confirm": True} if tool == "rollback" else {}))["success"]
        assert run_command(form, ["shop", *(["--yes"] if form == "rollback" else [])]) == 1
    assert releases[1] == []
