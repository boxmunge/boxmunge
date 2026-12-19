# SPDX-License-Identifier: Apache-2.0
"""project.get, project.health and inbox.list."""
from __future__ import annotations

import json

import pytest

from boxmunge.api.dev.fixture_host import FixtureHost
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from tests.api.fakes import StubHost, make_invoker

WEBUI = Principal.plugin("webui")


def _call(paths, name, params, host=None):
    invoker = make_invoker(paths, host=host or FixtureHost(paths))
    return invoker.invoke(name, params, WEBUI).data


def _code(paths, name, params, host=None) -> ActionError:
    with pytest.raises(ActionError) as excinfo:
        _call(paths, name, params, host)
    return excinfo.value


def test_running_project(fixture_paths) -> None:
    shop = _call(fixture_paths, "project.get", {"project": "shop"})
    assert shop["lifecycle"] == "running"
    assert shop["health"]["status"] == "ok" and shop["health"]["failure_reason"] is None
    assert shop["deploy"]["current_ref"].startswith("shop-")
    assert len(shop["deploy"]["history"]) == 1
    assert shop["staging"] == {"active": False, "id": None, "ref": None, "state": None}
    assert shop["paused"] is None and shop["quarantine"] is None


@pytest.mark.parametrize("backup", [None, {"type": "none"},
                                  {"type": "custom", "service": "web",
                                   "dump_command": "dump", "restore_command": "restore"}])
def test_project_get_exposes_manifest_backup_type(fixture_paths, backup):
    import yaml
    path = fixture_paths.project_manifest("shop")
    manifest = yaml.safe_load(path.read_text())
    if backup is None:
        manifest.pop("backup", None)
    else:
        manifest["backup"] = backup
    path.write_text(yaml.safe_dump(manifest))
    result = _call(fixture_paths, "project.get", {"project": "shop"})
    assert result["backup_type"] == (backup or {}).get("type", "none")


def test_project_without_manifest_has_unknown_backup_type(fixture_paths):
    assert _call(fixture_paths, "project.get", {"project": "newapp"})["backup_type"] is None


@pytest.mark.parametrize("damage", ["yaml", "mapping", "unreadable"])
def test_bad_manifest_only_removes_backup_type(fixture_paths, damage):
    before = _call(fixture_paths, "project.get", {"project": "blog"})
    manifest = fixture_paths.project_manifest("blog")
    if damage == "unreadable":
        manifest.unlink()
        manifest.mkdir()
    else:
        manifest.write_text("backup: [" if damage == "yaml" else "[]")
    result = _call(fixture_paths, "project.get", {"project": "blog"})
    assert result["backup_type"] is None
    for key in ("backup_type", "backup_available"):
        before.pop(key, None)
        result.pop(key, None)
    assert result == before


def test_paused_quarantined_staged_and_pre_registered(fixture_paths) -> None:
    blog = _call(fixture_paths, "project.get", {"project": "blog"})
    assert blog["lifecycle"] == "paused"
    assert blog["paused"]["reason"] == "Content freeze until the redesign ships"
    billing = _call(fixture_paths, "project.get", {"project": "billing"})
    assert billing["lifecycle"] == "quarantined"
    assert billing["quarantine"]["cve_id"] == "CVE-2026-32003"
    assert billing["quarantine"]["action_complete"] is True
    wiki = _call(fixture_paths, "project.get", {"project": "wiki"})
    assert wiki["staging"]["active"] is True and wiki["staging"]["ref"].startswith("wiki-")
    assert wiki["staging"]["state"] == "ready" and wiki["staging"]["id"]
    assert wiki["health"]["consecutive_failures"] == 3
    newapp = _call(fixture_paths, "project.get", {"project": "newapp"})
    assert newapp["lifecycle"] == "pre_registered"
    assert newapp["deploy"] == {"current_ref": None, "deployed_at": None, "meta": None, "history": []}


def test_an_open_install(fixture_paths) -> None:
    shop = _call(fixture_paths, "project.get", {"project": "shop"})
    assert shop["install"]["source"] == "bundle" and shop["install"]["phase"] == "installed"
    assert shop["install"]["ref"].startswith("shop-") and shop["install"]["id"]
    blog = _call(fixture_paths, "project.get", {"project": "blog"})
    assert blog["install"] is None
    wiki = _call(fixture_paths, "project.get", {"project": "wiki"})
    assert wiki["install"] is None


def test_monitor_stopped_project(fixture_paths) -> None:
    fixture_paths.project_health_state("shop").write_text(
        '{"status": "critical_stopped", "stopped_at": "2999-01-01T00:00:00+00:00"}')
    assert _call(fixture_paths, "project.get", {"project": "shop"})["lifecycle"] == \
        "monitor_stopped"


@pytest.mark.parametrize("name", ["shop\n", "../shop", "Shop", ""])
def test_names_outside_the_pattern_are_invalid(fixture_paths, name) -> None:
    error = _code(fixture_paths, "project.get", {"project": name})
    assert error.code is ErrorCode.INVALID_PARAMS


@pytest.mark.parametrize("name", ["caddy", "system", "shop-staging", "boxmunge-selftest"])
def test_reserved_names_are_invalid_not_looked_up(fixture_paths, name) -> None:
    (fixture_paths.projects / name).mkdir()
    error = _code(fixture_paths, "project.get", {"project": name})
    assert error.code is ErrorCode.INVALID_PARAMS
    assert "reserved" in error.message


def test_the_self_tests_project_is_no_projects_while_it_runs(fixture_paths) -> None:
    """Paths accept the self-test's project (it stores under it), but no
    action may name it: a job queued on it (existing_project, as the invoker
    admits jobs) would act on a running self-test."""
    from boxmunge.api.actions._common import existing_project
    from boxmunge.paths import SELF_TEST_PROJECT
    (fixture_paths.projects / SELF_TEST_PROJECT / "backups").mkdir(parents=True)
    (fixture_paths.projects / SELF_TEST_PROJECT / "manifest.yml").write_text("project: x\n")
    with pytest.raises(ActionError) as excinfo:
        existing_project(fixture_paths, SELF_TEST_PROJECT)
    assert excinfo.value.code is ErrorCode.INVALID_PARAMS and "reserved" in excinfo.value.message
    error = _code(fixture_paths, "backups.list", {"project": SELF_TEST_PROJECT})
    assert error.code is ErrorCode.INVALID_PARAMS


def test_unknown_project_is_not_found(fixture_paths) -> None:
    error = _code(fixture_paths, "project.get", {"project": "ghost"})
    assert error.code is ErrorCode.NOT_FOUND
    assert "projects.list" in error.message


@pytest.mark.parametrize("state_file,content", [
    ("project_health_state", "{not json"),
    ("project_paused_state", "{not json"),
    ("project_paused_state", "[]"),
    ("project_paused_state", "{}"),
])
def test_corrupt_state_fails_naming_the_file(fixture_paths, state_file, content) -> None:
    path = getattr(fixture_paths, state_file)("blog")
    path.write_text(content)
    error = _code(fixture_paths, "project.get", {"project": "blog"})
    assert error.code is ErrorCode.FAILED
    assert str(path) in error.message


def test_project_health_reports_the_check(fixture_paths) -> None:
    wiki = _call(fixture_paths, "project.health", {"project": "wiki"})
    assert wiki == {"project": "wiki", "exit_code": 1, "status": "warning",
                    "smoke": {"status": "warning", "message": "GET /health returned 503"}}


def test_project_health_needs_a_deployed_project(fixture_paths) -> None:
    error = _code(fixture_paths, "project.health", {"project": "newapp"})
    assert error.code is ErrorCode.CONFLICT


def test_project_health_check_errors_fail(fixture_paths) -> None:
    host = StubHost(checks={"shop": {"project": "shop", "exit_code": 1,
                                     "error": "Manifest is not valid YAML"}})
    error = _code(fixture_paths, "project.health", {"project": "shop"}, host)
    assert error.code is ErrorCode.FAILED and "not valid YAML" in error.message


def test_inbox_list(fixture_paths) -> None:
    bundles = _call(fixture_paths, "inbox.list", {})["bundles"]
    assert [b["project"] for b in bundles] == ["shop", "wiki"]
    assert all(b["size"] == 2048 for b in bundles)
    only_wiki = _call(fixture_paths, "inbox.list", {"project": "wiki"})["bundles"]
    assert [b["project"] for b in only_wiki] == ["wiki"]


def _rewrite_json(path, **changes):
    record = json.loads(path.read_text())
    for key, value in changes.items():
        if value is ...:
            del record[key]
        else:
            record[key] = value
    path.write_text(json.dumps(record))


def test_a_quarantine_record_with_a_null_field_fails_naming_the_file(fixture_paths) -> None:
    path = fixture_paths.project_quarantine_state("billing")
    _rewrite_json(path, explanation=None)
    error = _code(fixture_paths, "project.get", {"project": "billing"})
    assert error.code is ErrorCode.FAILED and str(path) in error.message


def test_a_registered_project_with_no_directory_yet_is_registered(fixture_paths) -> None:
    """project-add records the name before anything else exists."""
    registry = fixture_paths.state / "projects.txt"
    registry.write_text(registry.read_text() + "fresh\n")
    fresh = _call(fixture_paths, "project.get", {"project": "fresh"})
    assert fresh["lifecycle"] == "registered"
    assert fresh["deploy"] == {"current_ref": None, "deployed_at": None, "meta": None, "history": []}
    assert fresh["paused"] is None and fresh["quarantine"] is None


def test_project_view_includes_patch_records(fixture_paths) -> None:
    from tests.autofix_helpers import mark_patching, patch_record, write_patches
    write_patches(fixture_paths, "shop", patch_record("shop", "web"),
                  patch_record("shop", "worker", cves=("CVE-2026-3",)))
    mark_patching(fixture_paths, "shop", ("CVE-2026-4",), downtime=False)
    shop = _call(fixture_paths, "project.get", {"project": "shop"})
    web, worker = shop["patches"]
    assert web == {
        "service": "web", "base_ref": "nginx:1.27", "base_digest": "sha256:" + "b" * 64,
        "patched_ref": "boxmunge.invalid/shop/web:autofix-aaaaaaaaaaaa",
        "patched_image_id": "sha256:" + "a" * 64,
        "packages": [{"name": "openssl", "before": "3.0.1-1", "after": "3.0.2-1"}],
        "cves": ["CVE-2026-1"], "created_at": "2026-11-14T03:10:00Z", "trigger": "urgent"}
    assert worker["service"] == "worker" and worker["cves"] == ["CVE-2026-3"]
    assert shop["autofixing"]["cves"] == ["CVE-2026-4"]
    blog = _call(fixture_paths, "project.get", {"project": "blog"})
    assert blog["patches"] == [] and blog["autofixing"] is None


def test_project_get_shows_release_meta_and_null_for_old_records(fixture_paths) -> None:
    from boxmunge.state import read_state, write_state
    path = fixture_paths.project_deploy_state("shop")
    state = read_state(path)
    meta = {"by": "agent:mcp(claude)", "via": "deploy", "outcome": "failed", "duration_s": 9,
            "change": "Fix VAT", "commit": "b" * 40}
    state["meta"] = meta
    state["history"][0]["meta"] = {**meta, "outcome": "deployed", "secret": "dropped"}
    write_state(path, state)
    deploy = _call(fixture_paths, "project.get", {"project": "shop"})["deploy"]
    assert deploy["meta"] == meta
    assert deploy["history"][0]["meta"] == {**meta, "outcome": "deployed"}
    del state["meta"], state["history"][0]["meta"]
    write_state(path, state)
    old = _call(fixture_paths, "project.get", {"project": "shop"})["deploy"]
    assert old["meta"] is None and old["history"][0]["meta"] is None
