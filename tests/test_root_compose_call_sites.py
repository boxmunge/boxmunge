"""Every start of a project's containers goes through the start checks.

boxmunge.compose_guard re-validates a project and checks its bind sources
before `docker compose up` or `start`. A call site that reached
docker.compose_up directly, or built its own `compose up` argv, would
recreate containers from files nobody re-checked. The static tests find
every such site; the behavioural ones prove each root-run path refuses a
tampered project and leaves its containers alone.
"""
from __future__ import annotations

import ast
import os
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

import boxmunge.container_update_apply as cua
from boxmunge.compose_guard import ComposeRefused
from tests.deploy_helpers import mark_deployed

SRC = Path(__file__).resolve().parents[1] / "src" / "boxmunge"
GUARD = "compose_guard.py"
# The primitives themselves, and the self-test canary: boxmunge's own fixed
# compose file under canary/, outside every project.
RAW_ALLOWED = {"docker.py", "commands/self_test_cmd.py"}
# Functions that create or start a project's build worker: a platform
# container from the pinned BuildKit image with arguments boxmunge fixes,
# never a project service.
RAW_ALLOWED_FUNCTIONS = {("project_builder.py", "_create_worker"), ("project_builder.py", "_start")}
_PRIMITIVES = {"compose_up", "start_containers"}
_START_VERBS = {"up", "start", "restart", "create"}


def _modules():
    for path in sorted(SRC.rglob("*.py")):
        yield str(path.relative_to(SRC)), ast.parse(path.read_text())


def _called_name(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


def _calls(tree: ast.AST, names: set[str]) -> list[ast.Call]:
    return [n for n in ast.walk(tree)
            if isinstance(n, ast.Call) and _called_name(n) in names]


def _builds_docker_command(func: ast.AST) -> bool:
    for node in ast.walk(func):
        if isinstance(node, ast.List) and node.elts:
            first = node.elts[0]
            if isinstance(first, ast.Constant) and first.value == "docker":
                return True
        if isinstance(node, ast.Call) and _called_name(node) == "compose_command":
            return True
    return False


# `docker volume create` and `docker network create` start no container:
# `buildx create` registers builder metadata; it starts no project service.
# Exactly those argv prefixes, never a value elsewhere.
_NOT_CONTAINER_OBJECTS = {"volume", "network", "buildx"}


def _literal(node: ast.AST) -> object:
    return node.value if isinstance(node, ast.Constant) else None


def _start_verbs(func: ast.AST) -> list[int]:
    """Lines where a start verb is a literal element of an argv list."""
    lines = []
    for node in ast.walk(func):
        if not isinstance(node, (ast.List, ast.Tuple)):
            continue
        elts = node.elts
        exempt = (len(elts) > 2 and _literal(elts[0]) == "docker"
                  and _literal(elts[1]) in _NOT_CONTAINER_OBJECTS)
        lines += [elt.lineno for i, elt in enumerate(elts)
                  if _literal(elt) in _START_VERBS and not (exempt and i == 2 and _literal(elt) == "create")]
    return lines


@pytest.mark.parametrize("argv, flagged", [
    ('["docker", "volume", "create", x]', False),
    ('["docker", "network", "create", x]', False),
    ('["docker", "buildx", "create", "--name", x]', False),
    ('["docker", "compose", "--profile", "buildx", "create"]', True),
    ('["docker", "create", x]', True),
    ('["docker", "container", "create", x]', True),
    ('["docker", "compose", "-p", p, "up", "-d"]', True),
    ('["docker", "compose", "--profile", "network", "up"]', True),
    ('["docker", "compose", "--profile", "volume", "create"]', True),
    ('["docker", "volume", "rm", x, "start"]', True),
])
def test_the_scan_tells_container_starts_from_other_creates(argv, flagged) -> None:
    func = ast.parse(f"def f():\n    run({argv})\n").body[0]
    assert _builds_docker_command(func) and bool(_start_verbs(func)) is flagged


def test_only_the_guard_calls_the_compose_start_primitives() -> None:
    offenders = [f"{rel}:{call.lineno}" for rel, tree in _modules() if rel != GUARD
                 for call in _calls(tree, _PRIMITIVES)]
    assert not offenders, (
        f"compose_up/start_containers called outside compose_guard: {offenders}. "
        f"Use compose_guard.compose_up_checked / start_containers_checked.")


def test_only_the_guard_creates_image_retention_containers() -> None:
    sites = [(rel, call.lineno) for rel, tree in _modules()
             for call in _calls(tree, {"create_image_retention"})]
    assert len(sites) == 1 and sites[0][0] == GUARD, sites


def test_no_module_builds_its_own_compose_start_command() -> None:
    offenders = []
    for rel, tree in _modules():
        if rel in RAW_ALLOWED:
            continue
        for func in ast.walk(tree):
            if isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and (rel, func.name) not in RAW_ALLOWED_FUNCTIONS \
                    and _builds_docker_command(func):
                offenders += [f"{rel}:{line}" for line in _start_verbs(func)]
    assert not offenders, f"hand-built docker start commands: {offenders}"


def test_platform_starts_are_container_update_and_the_migration() -> None:
    sites = [rel for rel, tree in _modules() for _ in _calls(tree, {"compose_up_platform"})]
    # identity/service.py: the platform's own IdP stack (project boxmunge-idp), a fixed compose file outside every project
    assert sites == ["container_update_apply.py", "identity/service.py", "userns/bringup.py"]  # bringup starts both stacks through _platform_up


def test_only_self_test_starts_the_canary_unchecked() -> None:
    sites = [rel for rel, tree in _modules() for _ in _calls(tree, {"compose_up_canary"})]
    assert sites == ["commands/restore.py"]
    canary = [f"{rel}:{call.lineno}" for rel, tree in _modules()
              for call in ast.walk(tree) if isinstance(call, ast.Call)
              for kw in call.keywords
              if kw.arg == "canary" and isinstance(kw.value, ast.Constant) and kw.value.value]
    assert [c.split(":")[0] for c in canary] == ["commands/self_test_cmd.py"], canary


def test_the_scan_finds_the_checked_call_sites() -> None:
    """Guards the scan itself: it must keep seeing the real call sites."""
    names = {"compose_up_checked", "start_containers_checked", "check_start",
             "check_containers_start"}
    sites = sorted({rel for rel, tree in _modules() if rel != GUARD
                    for _ in _calls(tree, names)})
    assert sites == [
        "backup_offline.py", "commands/data_cmd.py", "commands/deploy.py", "commands/quarantine_lift.py",
        "commands/recover_cmd.py", "commands/restore.py",
        "commands/resume_cmd.py", "commands/rollback.py", "commands/upgrade_offline.py",
        "commands/upgrade_steps.py", "container_recreate.py", "cve/quarantine.py",
        "production_stopped.py", "staging_bringup.py", "staging_data.py",
        "userns/bringup.py",
    ]


# ---------------------------------------------------------------------------
# Each root-run path refuses a tampered project
# ---------------------------------------------------------------------------

NAME = "shop"


@pytest.fixture
def tampered(tmp_path: Path):
    """A deployed project whose data/uploads mount a container has since
    replaced with a symlink to another directory of the project."""
    from boxmunge.paths import BoxPaths
    paths = BoxPaths(root=tmp_path / "bm")
    for d in (paths.config, paths.deploy_state, paths.health_state, paths.logs,
              paths.caddy_sites):
        d.mkdir(parents=True)
    paths.config_file.write_text(yaml.safe_dump({
        "hostname": "box.example.com",
        "pushover": {"user_key": "u", "app_token": "t"},
    }))
    project_dir = paths.project_dir(NAME)
    (project_dir / "data" / "uploads").mkdir(parents=True)
    (project_dir / "manifest.yml").write_text(yaml.safe_dump({
        "schema_version": 2, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "project": NAME,
        "source": "bundle", "hosts": [f"{NAME}.example.com"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
        "backup": {"type": "postgres", "service": "web", "dump_command": "d",
                   "restore_command": "r"},
    }))
    (project_dir / "compose.yml").write_text(yaml.safe_dump({"services": {"web": {
        "image": "nginx:1.27", "volumes": ["./data/uploads:/uploads"]}}}))
    mark_deployed(paths, NAME)
    (project_dir / "media").mkdir()
    (project_dir / "data" / "uploads").rmdir()
    os.symlink("../media", project_dir / "data" / "uploads")
    sent: list[str] = []
    with patch("boxmunge.compose_guard.compose_up") as up, \
            patch("boxmunge.compose_guard.start_containers") as start, \
            patch("boxmunge.alert_channels.pushover.send_notification",
                  lambda u, t, title, body, priority=0: sent.append(title) or True):
        yield paths, sent, up, start


def _assert_refused(tampered) -> None:
    paths, sent, up, start = tampered
    up.assert_not_called()
    start.assert_not_called()
    assert any("start refused" in t for t in sent), sent
    assert "data/uploads is a symlink" in paths.log_file.read_text()


def test_upgrade_restart_refuses(tampered) -> None:
    from boxmunge.commands.upgrade_steps import restart_projects
    restart = restart_projects(tampered[0], refused=())
    assert restart.succeeded == [] and restart.failed == []
    assert restart.start_refused == [NAME]
    _assert_refused(tampered)


def test_container_update_refuses_and_does_not_roll_back(tampered, fake_containers) -> None:
    import boxmunge.container_update as cu
    from boxmunge.commands.container_update_cmd import update_project
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.supply_chain.gate import Step, StepKind
    from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, read_ledger, update_ledger
    paths = tampered[0]
    old, new = "sha256:" + "1" * 64, "sha256:" + "2" * 64
    at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    entry = Entry("nginx:1.27", "docker.io/library/nginx", Approval(old, "deploy", at),
                  None, (), None, None)
    update_ledger(paths, NAME, lambda _: Ledger(NAME, {"web": entry}, {}))
    ledger = read_ledger(paths, NAME)
    target = UpdateTarget(name=NAME, project_dir=paths.project_dir(NAME),
                          compose_files=["compose.yml", "compose.boxmunge.yml"],
                          strategy="rollback_to_previous", has_backup=False,
                          cooldown_hours=24)
    step = Step("web", StepKind.APPLY, new, "cooldown", None, "soaked")
    with patch.object(cu, "plan", return_value=(ledger, (step,))), \
            patch.object(cua, "pull_by_digest", return_value="sha256:" + "3" * 64), \
            patch.object(cua, "guard_pull", return_value={}), \
            patch.object(cua, "render"):
        result = update_project(paths, target, dry_run=False)
    assert result["status"] == "failed" and result["reason"].startswith("refused:")
    assert result["rollback_attempted"] is False
    assert read_ledger(paths, NAME).services["web"].approved.digest == old
    _assert_refused(tampered)


def test_recover_refuses(tampered) -> None:
    from boxmunge.commands import recover_cmd
    from boxmunge.state import write_state
    paths = tampered[0]
    write_state(paths.project_health_state(NAME), {"status": "critical_stopped"})
    with patch.object(recover_cmd, "caddy_reload"):
        assert recover_cmd.run_recover(NAME, paths, yes=True) == 1
    _assert_refused(tampered)


def test_resume_refuses_before_pulling_or_releasing_restart_policies(tampered) -> None:
    from boxmunge.commands import resume_cmd
    from boxmunge.pause import is_paused, write_paused_state
    paths = tampered[0]
    write_paused_state(NAME, paths)
    with patch.object(resume_cmd, "pull_by_digest") as pull, \
            patch.object(resume_cmd, "release_restart_policies") as release:
        assert resume_cmd.run_resume(NAME, paths, yes=True) == 3
    pull.assert_not_called()
    release.assert_not_called()
    assert is_paused(NAME, paths)
    _assert_refused(tampered)


def test_security_resume_refuses_before_restoring_routing(tampered) -> None:
    from boxmunge.commands import quarantine_lift, security_resume
    from boxmunge.cve.quarantine import is_quarantined
    from boxmunge.state import write_state
    paths = tampered[0]
    write_state(paths.project_quarantine_state(NAME), {"cve_id": "CVE-2099-0001"})
    with patch.object(quarantine_lift, "prepare_caddy_config") as caddy:
        assert security_resume._resume_lift(paths, NAME) == 1
    caddy.assert_not_called()
    assert is_quarantined(NAME, paths)
    _assert_refused(tampered)


def test_restore_refuses_before_stopping_the_project(tampered) -> None:
    from boxmunge.commands import restore
    paths = tampered[0]
    with patch.object(restore, "compose_down") as down:
        rc = restore._replace_data(NAME, paths, "web", "r", Path("/nonexistent"),
                                   Path("/nonexistent"), None, leave_stopped=False)
    assert rc == 1
    down.assert_not_called()
    _assert_refused(tampered)


def test_staging_copy_refuses_before_stopping_production(tampered) -> None:
    from boxmunge import staging_data
    from boxmunge.staged_release import load_slot, new_meta, slot_dir, write_meta
    from boxmunge.staging_copy_plan import CopyPlan
    paths = tampered[0]
    # The slot the copy would record production's stop in.
    (slot_dir(paths, NAME) / "release").mkdir(parents=True)
    write_meta(slot_dir(paths, NAME), new_meta("bundle", f"{NAME}-v2", None))
    uploads = str(paths.project_dir(NAME) / "data" / "uploads")
    with patch.object(staging_data, "_running",
                      side_effect=lambda p: [f"{NAME}-web-1"] if p == NAME else []), \
            patch.object(staging_data, "verify_plan", return_value=[]), \
            patch.object(staging_data, "_run") as run, \
            patch("boxmunge.docker_containers.container_bind_sources",
                  return_value=[(uploads, True)]):
        with pytest.raises(ComposeRefused):
            staging_data.copy_production_data(paths, NAME, CopyPlan())
    assert not [c for c in run.call_args_list if c.args[0][:2] == ["docker", "stop"]]
    assert load_slot(paths, NAME).production_stopped is None
    _assert_refused(tampered)


def _untamper(tampered):
    paths = tampered[0]
    uploads = paths.project_dir(NAME) / "data" / "uploads"
    uploads.unlink()
    uploads.mkdir()
    return tampered


def test_production_and_staging_starts_are_allowed_while_slot_staged(tampered) -> None:
    """A stage in the slot leaves the project directory as production's:
    production starts as usual, and staging runs from the slot."""
    from boxmunge.compose_guard import compose_up_checked, start_containers_checked
    from boxmunge.staged_release import new_meta, release_dir, slot_dir, write_meta
    paths, _, up, start = _untamper(tampered)
    # Staging runs from the slot, with its own files, whatever production's hold.
    slot = slot_dir(paths, NAME)
    release = release_dir(slot)
    release.mkdir(parents=True)
    pdir = paths.project_dir(NAME)
    (release / "manifest.yml").write_text((pdir / "manifest.yml").read_text())
    (release / "compose.yml").write_text(yaml.safe_dump({"services": {"web": {
        "image": "nginx:1.28"}}}))
    (slot / "compose.staging-base.yml").write_text((release / "compose.yml").read_text())
    (slot / "compose.boxmunge-staging.yml").write_text("services: {}\n")
    write_meta(slot, new_meta("bundle", f"{NAME}-v2", None))
    compose_up_checked(paths, NAME, component="stage", staging=True, record=True)
    assert up.call_args.kwargs["project_directory"] == release
    compose_up_checked(paths, NAME, component="upgrade", compose_files=["compose.yml"],
                       record=True)
    assert up.call_args.args[0] == paths.project_dir(NAME)
    with patch("boxmunge.docker_containers.container_bind_sources", return_value=[]):
        start_containers_checked(paths, NAME, [f"{NAME}-web-1"], component="stage")
    assert up.call_count == 2
    start.assert_called_once()
