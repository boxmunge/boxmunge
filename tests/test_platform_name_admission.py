# SPDX-License-Identifier: Apache-2.0
"""Platform name checks hold at admission, after readiness has already passed."""
import ast
import re
from pathlib import Path

import pytest
import yaml

from boxmunge import gate_start
from boxmunge.commands import deploy, stage_cmd
from boxmunge.platform_names import (
    PLATFORM_COMPOSE_PROJECTS, compose_project_collision, platform_compose_projects,
    project_alias_collisions,
)
from boxmunge.project_registry import add_project
from boxmunge.readiness import evaluate
from boxmunge.staged_release import release_dir, slot_dir
from tests.bundle_helpers import manifest_text, place_bundle
from tests.readiness_helpers import findings, tree_state
from tests.stage_helpers import V1, V2, staging_docker_off
from tests import test_platform_name_readiness as readiness_tests
from tests import test_plugin_lifecycle as plugin_tests

manager = plugin_tests.manager
box = readiness_tests.box
legacy_project = readiness_tests.legacy_project


def release(project, service):
    return {"manifest.yml": manifest_text(project).replace("  web:", f"  {service}:"),
            "compose.yml": f"services:\n  {service}:\n    image: nginx\n"}


@pytest.mark.parametrize("command", ["deploy", "stage"])
@pytest.mark.parametrize("service", ["gate", "caddy"])
def test_existing_project_cannot_add_a_platform_alias(paths, command, service, capsys):
    project = "boxmunge"
    (paths.state / "projects.txt").write_text(project + "\n")
    place_bundle(paths, project, V1)
    with staging_docker_off() as docker:
        assert deploy.run_deploy(project, paths, ref=V1, no_snapshot=True) == 0
        old = paths.project_manifest(project).read_bytes()
        site = paths.project_caddy_site(project).read_bytes()
        candidate = place_bundle(paths, project, V2, files=release(project, service))
        manifest = yaml.safe_load(release(project, service)["manifest.yml"])
        [collision] = project_alias_collisions(paths, project, manifest)
        count = docker["up"].call_count
        if command == "deploy":
            code = deploy.run_deploy(project, paths, ref=V2, no_snapshot=True)
        else:
            code = stage_cmd.run_stage(project, paths, ref=V2)
        assert code != 0
        output = capsys.readouterr()
        assert collision.message in output.err and collision.remedy in output.err
        assert paths.project_manifest(project).read_bytes() == old
        assert paths.project_caddy_site(project).read_bytes() == site
        assert docker["up"].call_count == count
        assert candidate.is_file()


@pytest.mark.parametrize("project", ["boxmunge", "boxmunge-gate-next"])
def test_nonexact_platform_alias_still_deploys_and_stages(paths, project):
    (paths.state / "projects.txt").write_text(project + "\n")
    place_bundle(paths, project, V1, files=release(project, "gate-next"))
    place_bundle(paths, project, V2, files=release(project, "gate-next"))
    with staging_docker_off() as docker:
        assert deploy.run_deploy(project, paths, ref=V1, no_snapshot=True) == 0
        assert stage_cmd.run_stage(project, paths, ref=V2) == 0
        assert docker["up"].call_count == 2


@pytest.mark.parametrize("staged", [False, True])
def test_plugin_install_refuses_an_existing_production_or_actual_staged_alias(manager, paths, staged):
    project, plugin = "boxmunge-plugin", "staging-dashboard" if staged else "dashboard"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    paths.project_manifest(project).write_text(manifest_text(project))
    if staged:
        candidate = release_dir(slot_dir(paths, project))
        candidate.mkdir(parents=True)
    else:
        candidate = paths.project_dir(project)
    (candidate / "manifest.yml").write_text(release(project, "dashboard")["manifest.yml"])
    manager.backend.block["name"] = plugin
    artifact = manager.backend.artifact
    def named(*args):
        result = artifact(*args)
        result["manifest"]["project"] = plugin
        return result
    manager.backend.artifact = named
    with pytest.raises(ValueError, match=f"platform name boxmunge-plugin-{plugin}") as refused:
        plugin_tests.install(manager)
    assert project in str(refused.value) and "service dashboard" in str(refused.value)
    assert "persistent volume declarations" in str(refused.value)
    assert manager.backend.calls == ["artifact"]
    assert not manager.store.entries()


def test_plugin_install_allows_a_nonexact_existing_project_alias(manager, paths):
    project = "boxmunge-plugin"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    paths.project_manifest(project).write_text(release(project, "dashboard-next")["manifest.yml"])
    assert plugin_tests.install(manager)["phase"] == "active"


def test_exact_platform_compose_project_blocks_readiness_and_registration(box):
    project = "boxmunge-gate"
    legacy_project(box, project)
    before = tree_state(box.root)
    collision = compose_project_collision(box, project)
    result = evaluate(box)
    [finding] = [f for f in findings(result) if f.id == "project.platform_compose"]
    assert result.result == "blocked"
    assert finding.message == collision.message and finding.remedy == collision.remedy
    assert "up --remove-orphans" in finding.message
    assert "do not run project-delete" in finding.remedy
    assert tree_state(box.root) == before
    with pytest.raises(ValueError, match="platform Compose project boxmunge-gate"):
        add_project(project, box)
    assert tree_state(box.root) == before


@pytest.mark.parametrize("command", ["deploy", "stage"])
def test_registered_platform_compose_project_never_reaches_a_start(paths, command, monkeypatch, capsys):
    project = "boxmunge-gate"
    (paths.state / "projects.txt").write_text(project + "\n")
    collision = compose_project_collision(paths, project)
    if command == "deploy":
        monkeypatch.setattr(deploy, "_deploy_bundle", lambda *a: pytest.fail("clash reached deploy"))
        assert deploy.run_deploy(project, paths, no_snapshot=True) != 0
    else:
        monkeypatch.setattr(stage_cmd, "_clear_leftovers", lambda *a: pytest.fail("clash reached staging cleanup"))
        assert stage_cmd.run_stage(project, paths) != 0
    output = capsys.readouterr()
    assert collision.message in output.err and collision.remedy in output.err


@pytest.mark.guard
def test_platform_compose_project_inventory_matches_units_defaults_and_plugin_calls(paths, monkeypatch):
    # Discover explicit projects from platform units, otherwise Compose's
    # default is the directory holding its platform Compose file.
    actual = set()
    for compose in Path.cwd().glob("*/compose.yml"):
        doc = yaml.safe_load(compose.read_text())
        if not any("container_name" in s for s in doc.get("services", {}).values()):
            continue
        name = compose.parent.name
        for unit in Path("systemd").glob("*.service"):
            source = unit.read_text()
            if f"WorkingDirectory=/opt/boxmunge/{compose.parent.name}\n" in source:
                [name] = set(re.findall(r"docker compose -p ([a-z0-9-]+)", source))
        actual.add(doc.get("name", name))
    assert actual == PLATFORM_COMPOSE_PROJECTS
    # Calls outside units must retain the same names, including plugin -p
    # name rather than assuming its prefixed container name is its project.
    observed = set()
    for filename in ("plugin_backend.py", "platform_services.py", "gate_start.py"):
        tree = ast.parse((Path("src/boxmunge") / filename).read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or len(node.args) < 3:
                continue
            if all(isinstance(arg, ast.Constant) for arg in node.args[:2]) and [a.value for a in node.args[:2]] == ["compose", "-p"]:
                value = node.args[2]
                observed.add(value.value if isinstance(value, ast.Constant) else ast.unparse(value))
    assert observed == {"PROJECT", "name"} and gate_start.PROJECT == "boxmunge-gate"
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"dashboard": object()})
    assert platform_compose_projects(paths) == actual | {"dashboard"}


@pytest.mark.parametrize("kind", ["fifo", "symlink-loop"])
def test_plugin_install_fails_closed_when_existing_project_aliases_are_unreadable(manager, paths, kind):
    import os
    project = "boxmunge-plugin"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    manifest = paths.project_manifest(project)
    if kind == "fifo":
        os.mkfifo(manifest)
    else:
        manifest.symlink_to("manifest.yml")
    with pytest.raises(ValueError, match="Cannot check project boxmunge-plugin's platform aliases"):
        plugin_tests.install(manager)
    assert manager.backend.calls == ["artifact"]
    assert not manager.store.entries()


def legacy_for_plugin(paths):
    project = "boxmunge-plugin"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    paths.project_manifest(project).write_text(manifest_text(project))
    return project


def test_plugin_install_refuses_a_legacy_project_mid_deploy(manager, paths):
    from boxmunge.fileutil import project_lock
    project = legacy_for_plugin(paths)
    with project_lock(project, paths):
        with pytest.raises(ValueError, match="legacy project is busy"):
            plugin_tests.install(manager)
    assert manager.backend.calls == ["artifact", "preflight"]
    assert not manager.store.entries()


def test_plugin_install_rechecks_aliases_after_preflight(manager, paths):
    project = legacy_for_plugin(paths)
    preflight = manager.backend.preflight
    def concurrent_deploy(host):
        preflight(host)
        paths.project_manifest(project).write_text(release(project, "dashboard")["manifest.yml"])
    manager.backend.preflight = concurrent_deploy
    with pytest.raises(ValueError, match="platform name boxmunge-plugin-dashboard"):
        plugin_tests.install(manager)
    assert manager.backend.calls == ["artifact", "preflight"]
    assert not manager.store.entries()


def test_plugin_names_are_published_under_legacy_locks_before_provision(manager, paths, monkeypatch):
    from boxmunge.fileutil import LockError, project_lock
    from boxmunge.platform_names import require_project_names
    project = legacy_for_plugin(paths)
    written, checked = manager.store.write, []
    # Use the test supervisor's checked registry just as the installed root
    # uses its root-owned store; no admission decisions are mocked.
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: manager.store.read())
    def publish(entries):
        if entries.get("dashboard", {}).get("phase") == "installing":
            with pytest.raises(LockError):
                with project_lock(project, paths):
                    pytest.fail("pending names published without the legacy lock")
            checked.append("locked")
        written(entries)
    manager.store.write = publish
    provision = manager.backend.provision
    def after_publish(*args):
        with project_lock(project, paths):
            with pytest.raises(ValueError, match="platform name boxmunge-plugin-dashboard"):
                require_project_names(paths, project, yaml.safe_load(release(project, "dashboard")["manifest.yml"]))
        checked.append("released-with-names-visible")
        provision(*args)
    manager.backend.provision = after_publish
    assert plugin_tests.install(manager)["phase"] == "active"
    assert checked == ["locked", "released-with-names-visible"]


@pytest.mark.parametrize("project", ["caddy", "system"])
def test_readiness_reports_exact_compose_names_even_in_older_invalid_registry_lines(box, project):
    (box.state / "projects.txt").write_text(project + "\n")
    before = tree_state(box.root)
    result = evaluate(box)
    assert result.result == "blocked"
    [finding] = [f for f in findings(result) if f.id == "project.platform_compose"]
    assert f"platform Compose project {project}" in finding.message
    assert "do not run project-delete" in finding.remedy
    assert tree_state(box.root) == before


def test_health_keeps_status_but_does_not_call_a_shared_compose_name_manageable(box):
    from boxmunge.health_checks.registry import check_registry_drift
    legacy_project(box, "boxmunge-gate")
    check = check_registry_drift(box)
    assert check.status == "ok"
    assert "platform Compose project boxmunge-gate" in check.detail
    assert "Do not deploy or stage" in check.detail
    assert "keeps working" not in check.detail and "No rename is required" not in check.detail


def test_rollback_rechecks_names_of_an_earlier_release(paths, monkeypatch, capsys):
    from boxmunge.commands.rollback import run_rollback
    from boxmunge.intake import IntakeError, validate_release_tree
    project = "boxmunge-plugin"
    (paths.state / "projects.txt").write_text(project + "\n")
    place_bundle(paths, project, V1, files=release(project, "dashboard"))
    place_bundle(paths, project, V2, files=release(project, "dashboard-next"))
    with staging_docker_off() as docker:
        assert deploy.run_deploy(project, paths, ref=V1, no_snapshot=True) == 0
        assert deploy.run_deploy(project, paths, ref=V2, no_snapshot=True) == 0
        old_manifest = paths.project_manifest(project).read_bytes()
        old_site = paths.project_caddy_site(project).read_bytes()
        target = paths.project_dir(project) / ".releases" / "previous"
        monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"dashboard": object()})
        # Rollback uses lenient values, but must produce the same refusal as
        # strict deploy admission before it changes live files or containers.
        with pytest.raises(IntakeError) as deploy_refused:
            validate_release_tree(target, project, paths, "deploy")
        calls = docker["up"].call_count
        assert run_rollback(project, paths, yes=True) != 0
        assert str(deploy_refused.value) in capsys.readouterr().err
        assert "platform name boxmunge-plugin-dashboard" in str(deploy_refused.value)
        assert paths.project_manifest(project).read_bytes() == old_manifest
        assert paths.project_caddy_site(project).read_bytes() == old_site
        assert docker["up"].call_count == calls


@pytest.mark.parametrize("kind", ["fifo", "symlink-loop"])
def test_unreadable_ordinary_project_does_not_block_plugin_alias_admission(manager, paths, kind):
    import os
    project = "shop"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    manifest = paths.project_manifest(project)
    if kind == "fifo":
        os.mkfifo(manifest)
    else:
        manifest.symlink_to("manifest.yml")
    assert plugin_tests.install(manager)["phase"] == "active"


def test_bare_plugin_project_collision_is_checked_without_opening_its_manifest(manager, paths):
    import os
    project = "dashboard"
    (paths.state / "projects.txt").write_text(project + "\n")
    paths.project_dir(project).mkdir()
    os.mkfifo(paths.project_manifest(project))
    with pytest.raises(ValueError, match="Project dashboard equals the plugin Compose project dashboard"):
        plugin_tests.install(manager)
    assert manager.backend.calls == ["artifact"]
    assert not manager.store.entries()


def test_a_lock_error_inside_plugin_admission_is_not_called_a_busy_legacy_project(paths):
    from boxmunge.fileutil import LockError
    from boxmunge.platform_names import locked_platform_projects
    project = legacy_for_plugin(paths)
    error = LockError("the plugin's own operation failed")
    with pytest.raises(LockError) as caught:
        with locked_platform_projects(paths):
            raise error
    assert caught.value is error
    # The legacy lock was still released on the body's error.
    from boxmunge.fileutil import project_lock
    with project_lock(project, paths):
        pass


@pytest.mark.parametrize("lenient", [False, True])
def test_plugin_registry_read_failure_becomes_an_intake_refusal(paths, monkeypatch, lenient):
    from boxmunge.intake import IntakeError, validate_release_tree
    from boxmunge.state import StateError
    project = "myapp"
    directory = paths.project_dir(project)
    directory.mkdir()
    for name, text in release(project, "web").items():
        (directory / name).write_text(text)
    def unreadable(_):
        raise StateError("Cannot read plugin registrations; repair plugins.yml")
    monkeypatch.setattr("boxmunge.plugin_store.installed", unreadable)
    with pytest.raises(IntakeError, match="Cannot read plugin registrations"):
        validate_release_tree(directory, project, paths, "start", lenient_values=lenient)
