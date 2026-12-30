# SPDX-License-Identifier: Apache-2.0
"""Historical namespace registrations stay usable unless an alias collides."""
import ast
import os
from pathlib import Path

import pytest
import yaml

from boxmunge.commands.health_cmd import HealthReport
from boxmunge.health_checks.registry import check_registry_drift
from boxmunge.platform_names import PLATFORM_CONTAINERS, platform_names
from boxmunge.plugin_overlay import generate as plugin_compose
from boxmunge.readiness import evaluate
from boxmunge.ui_caddy import GATE_UPSTREAM, plugin_upstream
from tests.deploy_helpers import mark_deployed
from tests.readiness_helpers import IMAGE, Recorder, add_project, findings, make_box, tree_state


@pytest.fixture
def box(tmp_path, monkeypatch):
    monkeypatch.setattr("boxmunge.docker_run.subprocess.run", Recorder())
    return make_box(tmp_path / "bm")


def legacy_project(paths, name, service="web"):
    (paths.state / "projects.txt").write_text(name + "\n")
    directory = add_project(paths, name)
    manifest = yaml.safe_load((directory / "manifest.yml").read_text())
    manifest["services"] = {service: manifest["services"]["web"]}
    (directory / "manifest.yml").write_text(yaml.safe_dump(manifest))
    (directory / "compose.yml").write_text(yaml.safe_dump({"services": {service: {"image": IMAGE}}}))
    mark_deployed(paths, name)
    return directory


@pytest.mark.guard
def test_static_platform_names_match_every_shipped_platform_compose():
    actual = set()
    definitions = sorted(Path.cwd().glob("*/compose*.yml"))
    assert definitions
    for path in definitions:
        doc = yaml.safe_load(path.read_text())
        actual.update(service["container_name"] for service in doc.get("services", {}).values()
                      if "container_name" in service)
    assert actual == PLATFORM_CONTAINERS
    assert GATE_UPSTREAM.split(".", 1)[0] in PLATFORM_CONTAINERS
    from boxmunge.system_container import CONTAINER_NAME
    from boxmunge.caddy_runtime_log import CADDY_CONTAINER
    assert {CONTAINER_NAME, CADDY_CONTAINER} <= PLATFORM_CONTAINERS


@pytest.mark.guard
def test_platform_container_name_generators_have_no_uninventoried_sites():
    # New named workers must extend the canonical names, not silently bypass
    # readiness. The other --name sites below are deliberately offline:
    # data/plugin-inspection helpers use --network none, and backup's one-off
    # has the application's own project/service identity. project_builder's
    # boxmunge-build-<project> worker sits on the default bridge, never on
    # boxmunge-proxy, so it has no proxy alias to collide with. The Caddy
    # site check's throwaway (caddy_site_guard) and the CVE autofix probe
    # (cve/autofix_build) and the identity gate probe's throwaway Caddy
    # (identity/gate_probe_sandbox) are --network none too.
    # docker.create_image_retention uses the checked canonical retention
    # name, never starts the container, and fixes --network none.
    sites = set()
    for path in Path("src/boxmunge").rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            named_argument = isinstance(node, ast.Constant) and node.value == "--name"
            explicit_name = isinstance(node, ast.Dict) and any(
                isinstance(key, ast.Constant) and key.value == "container_name"
                and isinstance(value, (ast.Constant, ast.JoinedStr))
                for key, value in zip(node.keys, node.values))
            if named_argument or explicit_name:
                sites.add(path.relative_to("src/boxmunge").as_posix())
    assert sites == {"plugin_overlay.py", "plugin_artifact.py", "data_helper.py", "backup_offline.py",
                     "project_builder.py", "caddy_site_guard.py", "cve/autofix_build.py",
                     "docker.py", "identity/gate_probe_sandbox.py"}, (
        "Update platform_names and its generator/Compose drift checks for new container names", sites)


@pytest.mark.parametrize("plugin", ["dashboard", "shop-metrics"])
def test_source_resource_names_match_canonical_formats(plugin):
    from boxmunge.platform_names import plugin_builder_name, plugin_image_tag, plugin_retention_name
    image = "sha256:" + "a" * 64
    assert plugin_builder_name(plugin) == f"boxmunge-build-{plugin}"
    assert plugin_image_tag(plugin, image) == f"boxmunge-plugin/{plugin}:aaaaaaaaaaaa"
    assert plugin_retention_name(plugin, image) == f"boxmunge-plugin-keep-{plugin}-aaaaaaaaaaaa"


@pytest.mark.parametrize("plugin", ["dashboard", "shop-metrics"])
def test_plugin_platform_names_match_generated_container_alias_and_caddy(paths, monkeypatch, plugin):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {plugin: object()})
    model = plugin_compose(plugin, "example.com/shop/ui@sha256:" + "a" * 64, 62000, 162000)
    service = model["services"]["ui"]
    generated = {service["container_name"], *service["networks"]["ingress"]["aliases"],
                 plugin_upstream(plugin).split(".", 1)[0]}
    assert len(generated) == 1
    assert platform_names(paths) == PLATFORM_CONTAINERS | generated


@pytest.mark.parametrize("project,service,installed", [
    ("boxmunge", "gate", {}),
    ("boxmunge-plugin", "dashboard", {"dashboard": object()}),
])
def test_readiness_blocks_exact_registered_project_alias_collision(box, monkeypatch, project, service, installed):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: installed)
    legacy_project(box, project, service)
    before = tree_state(box.root)
    result = evaluate(box)
    [collision] = [finding for finding in findings(result) if finding.id == "project.platform_alias"]
    assert result.result == "blocked" and collision.severity == "block"
    alias = f"{project}-{service}"
    assert project in collision.message and service in collision.message and alias in collision.message
    assert "platform name " + alias in collision.message
    assert f"`backup {project}`" in collision.remedy
    assert "manifest.yml and compose.yml" in collision.remedy
    assert "persistent volume declarations" in collision.remedy
    assert f"`stage {project}`" in collision.remedy and f"`promote {project}`" in collision.remedy
    assert "upgrade-check" in collision.remedy
    assert tree_state(box.root) == before


def test_readiness_also_checks_exact_staging_aliases(box, monkeypatch):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"staging-dashboard": object()})
    legacy_project(box, "boxmunge-plugin", "dashboard")
    result = evaluate(box)
    [collision] = [finding for finding in findings(result) if finding.id == "project.platform_alias"]
    assert result.result == "blocked"
    assert "service dashboard has staging proxy alias boxmunge-plugin-staging-dashboard" in collision.message


@pytest.mark.parametrize("project,service", [
    ("boxmunge-web", "web"), ("boxmunge", "gate-next"),
    ("boxmunge-plugin", "dashboard-next"),
])
def test_noncolliding_registered_namespace_project_only_gets_a_recommendation(box, monkeypatch, project, service):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"dashboard": object()})
    legacy_project(box, project, service)
    result = evaluate(box)
    assert result.result == "pass"
    assert not any(f.id == "project.platform_alias" for f in findings(result))
    [advice] = [finding for finding in findings(result) if finding.id == "project.platform_namespace"]
    assert advice.severity == "todo" and project in advice.message
    assert "keeps working" in advice.message and "recommendation" in advice.message
    assert "No rename is required" in advice.remedy and "signed snapshots" in advice.remedy
    assert "project-add <new-name>" in advice.remedy and f"project-delete {project}" in advice.remedy


def test_registered_namespace_name_awaiting_first_deploy_gets_readiness_advice(box):
    (box.state / "projects.txt").write_text("boxmunge-web\n")
    result = evaluate(box)
    assert result.result == "pass"
    [project] = result.projects
    assert project.name == "boxmunge-web"
    assert [f.id for f in project.findings] == ["project.platform_namespace"]


def test_namespace_health_recommendation_leaves_a_healthy_status_unchanged(box):
    legacy_project(box, "boxmunge-web")
    check = check_registry_drift(box)
    assert check.status == "ok" and HealthReport([check]).exit_code == 0
    assert "boxmunge-web" in check.detail and "keeps working" in check.detail
    assert "No rename is required" in check.detail and "signed snapshots" in check.detail


def test_namespace_health_recommendation_keeps_an_existing_warning(box):
    (box.state / "projects.txt").write_text("boxmunge-web\n")
    box.project_deploy_state("boxmunge-web").write_text('{}')
    check = check_registry_drift(box)
    assert check.status == "warn" and "unfinished removal" in check.detail
    assert "Existing project boxmunge-web keeps working" in check.detail


@pytest.mark.parametrize("project,service,expected", [
    ("boxmunge-web", "web", "pass"),
    ("boxmunge", "gate", "blocked"),
    ("boxmunge-plugin", "dashboard", "blocked"),
])
def test_readiness_reconstructs_missing_registry_without_writes(box, monkeypatch, project, service, expected):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"dashboard": object()})
    legacy_project(box, project, service)
    registry = box.state / "projects.txt"
    registry.unlink()
    before = tree_state(box.root)
    result = evaluate(box)
    assert result.result == expected
    [checked] = result.projects
    assert checked.name == project
    assert any(f.id == "project.platform_namespace" for f in checked.findings)
    assert any(f.id == "project.platform_alias" for f in checked.findings) == (expected == "blocked")
    assert not registry.exists()
    assert tree_state(box.root) == before


def test_read_only_registry_snapshot_is_shared_and_does_not_disable_later_migration(box):
    from boxmunge.project_registry import read_only_registry, read_registry
    legacy_project(box, "boxmunge-web")
    registry = box.state / "projects.txt"
    registry.unlink()
    with read_only_registry():
        reconstructed = read_registry(box)
        with read_only_registry():
            assert read_registry(box) is reconstructed
        assert reconstructed.names == {"boxmunge-web"}
        assert not registry.exists()
    assert read_registry(box) == reconstructed
    assert registry.read_text() == "boxmunge-web\n"


@pytest.mark.parametrize("kind", ["directory", "manifest-loop"])
def test_missing_registry_cannot_hide_an_unreadable_namespace_project(box, kind):
    if kind == "directory" and os.geteuid() == 0:
        pytest.skip("root enters any directory")
    directory = legacy_project(box, "boxmunge-web")
    registry = box.state / "projects.txt"
    registry.unlink()
    manifest = directory / "manifest.yml"
    if kind == "directory":
        directory.chmod(0)
    else:
        manifest.unlink()
        manifest.symlink_to("manifest.yml")
    try:
        result = evaluate(box)
    finally:
        directory.chmod(0o755)
    assert result.result == "blocked"
    [project] = result.projects
    assert project.name == "boxmunge-web"
    assert any(f.id == "project.unreadable" for f in project.findings)
    assert not registry.exists()
