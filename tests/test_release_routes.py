# SPDX-License-Identifier: Apache-2.0
"""Which modules start a release core, and what stands before each for a
project key."""
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge import mcp_server, mcp_tools
from boxmunge.access.tool_scope import TOOLS
from boxmunge.commands import deploy, promote_cmd, release_seam, rollback, stage_cmd
from boxmunge.commands.release_seam import RELEASE_FORMS
from boxmunge.mcp_server import call_tool
from boxmunge.project_registry import add_project
from boxmunge.release_pin import ENV_VAR, SESSION_VAR
from boxmunge.shell import run_command
from boxmunge.state import read_state
from tests.access_helpers import AGENT, open_with_key, put_access
from tests.bundle_helpers import manifest_text, place_bundle
from tests.stage_helpers import staging_docker_off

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
    assert command == form and env["BOXMUNGE_TEST_PIN"] == form and env[SESSION_VAR] == "1"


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


# --- with the real check and the real cores ------------------------------------

V1, V2, V3 = ("2026-10-13T100000000000", "2026-10-14T100000000000", "2026-10-15T100000000000")


@pytest.fixture
def shop(paths, monkeypatch, tmp_path):
    """shop with V1 in production, and a project key's session whose release
    commands run here, in the environment their process would have had."""
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr("boxmunge.bundle.BUNDLE_SCRATCH", scratch)
    add_project("shop", paths)
    place_bundle(paths, "shop", V1, {"VERSION": "v1\n"})
    with staging_docker_off():
        assert deploy.run_deploy("shop", paths, ref=V1) == 0
    commands = {"stage": stage_cmd.cmd_stage, "promote": promote_cmd.cmd_promote,
                "prod-deploy": deploy.cmd_deploy, "rollback": rollback.cmd_rollback}

    def run(argv, env=None, **_options):
        with monkeypatch.context() as process, staging_docker_off(), pytest.raises(SystemExit) as stop:
            for name in (ENV_VAR, SESSION_VAR):
                process.setenv(name, env[name])
            commands[argv[1]](argv[2:])
        return SimpleNamespace(returncode=stop.value.code or 0, stdout="", stderr="")
    monkeypatch.setattr("boxmunge.paths.BoxPaths", lambda: paths)
    for module in (deploy, rollback):
        monkeypatch.setattr(module, "BoxPaths", lambda: paths)
    monkeypatch.setattr("boxmunge.shell_scope.subprocess", SimpleNamespace(run=run))
    monkeypatch.setattr("boxmunge.mcp_tools.subprocess", SimpleNamespace(run=run, DEVNULL=None, PIPE=None, STDOUT=None))
    monkeypatch.setattr("boxmunge.shell.BoxPaths", lambda: paths)
    monkeypatch.setattr("boxmunge.access.caller.running_as_root", lambda: False)
    monkeypatch.setattr(mcp_server, "_get_paths", lambda: paths)
    monkeypatch.setattr(mcp_tools, "_get_paths", lambda: paths)
    paths.audit_log.touch()
    put_access(paths)
    open_with_key(monkeypatch, tmp_path, 2)
    return paths


def _shell(form):
    return run_command(form, ["shop", *(["--yes"] if form == "rollback" else [])]) == 0


def _mcp(form):
    tool = next(name for name, command in RELEASE_TOOLS.items() if command == form)
    return call_tool(tool, {"project": "shop"} | ({"confirm": True} if form == "rollback" else {}))["success"]


@pytest.mark.parametrize("release", [_shell, _mcp])
def test_a_project_key_releases_its_project(release, shop):
    version = shop.project_dir("shop") / "VERSION"
    place_bundle(shop, "shop", V2, {"VERSION": "v2\n"})
    assert release("stage") and version.read_text() == "v1\n"
    assert release("promote") and version.read_text() == "v2\n"
    assert read_state(shop.project_deploy_state("shop"))["meta"]["by"] == AGENT
    assert release("rollback") and version.read_text() == "v1\n"
    place_bundle(shop, "shop", V3, {"VERSION": "v3\n"})
    assert release("prod-deploy") and version.read_text() == "v3\n"


@pytest.mark.parametrize("release", [_shell, _mcp])
def test_a_release_that_changes_the_policy_is_the_owners(release, shop):
    place_bundle(shop, "shop", V2, {"VERSION": "v2\n", "hook.sh": "#!/bin/sh\n",
                                    "manifest.yml": manifest_text("shop") + "deploy:\n  pre_deploy: hook.sh\n"})
    assert not release("stage") and not release("prod-deploy")
    assert (shop.project_dir("shop") / "VERSION").read_text() == "v1\n"
