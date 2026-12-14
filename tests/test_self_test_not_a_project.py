# SPDX-License-Identifier: Apache-2.0
"""A running self-test is no project's: health and status pass over its directory.

`self-test` deploys canary/ under projects/SELF_TEST_PROJECT for about a minute.
On a 0.12.7 rehearsal box, a health run in that window warned about it
(project-containers, config-drift, backup-freshness) and `status` listed it,
because canary/manifest.yml still carried the name the self-test used before
0.12.7 and every directory scan counted the self-test's directory.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from boxmunge.commands.status import run_status
from boxmunge.health_checks.backup_freshness import check_backup_freshness
from boxmunge.health_checks.projects import check_config_drift, check_project_containers
from boxmunge.paths import SELF_TEST_PROJECT, BoxPaths
from boxmunge.project_inventory import project_dir_names, project_dirs

CANARY = Path(__file__).resolve().parent.parent / "canary"


def test_the_canary_manifest_names_the_directory_the_self_test_deploys_it_to() -> None:
    manifest = yaml.safe_load((CANARY / "manifest.yml").read_text())
    assert manifest["project"] == SELF_TEST_PROJECT


def _box(tmp_path: Path, *, with_manifest: bool) -> BoxPaths:
    """A box with one deployed project and a self-test in progress: its
    directory holds the canary, or (just created) only its marker."""
    paths = BoxPaths(root=tmp_path / "bm")
    for d in ["state/deploy", "state/health", "logs"]:
        (paths.root / d).mkdir(parents=True, exist_ok=True)
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n")
    app = paths.project_dir("myapp")
    app.mkdir(parents=True)
    (app / "manifest.yml").write_text(yaml.dump({
        "schema_version": 1, "id": "01TEST", "project": "myapp",
        "source": "bundle", "hosts": ["myapp.test"],
        "services": {"web": {"port": 8080, "routes": [{"path": "/"}]}},
    }))
    selftest = paths.project_dir(SELF_TEST_PROJECT)
    if with_manifest:
        shutil.copytree(CANARY, selftest)
    else:
        selftest.mkdir()
    (selftest / ".self-test-canary").touch()
    return paths


@pytest.mark.parametrize("with_manifest", [True, False])
def test_directory_scans_pass_over_it(tmp_path, with_manifest) -> None:
    paths = _box(tmp_path, with_manifest=with_manifest)
    assert [d.name for d in project_dirs(paths)] == ["myapp"]
    assert project_dir_names(paths) == ["myapp"]


def test_health_rows_do_not_name_it(tmp_path, fake_containers) -> None:
    paths = _box(tmp_path, with_manifest=True)
    fake_containers.run("myapp", "web", "sha256:" + "1" * 64)
    for check in (check_project_containers(paths), check_config_drift(paths),
                  check_backup_freshness(paths)):
        assert SELF_TEST_PROJECT not in (check.detail or ""), (check.name, check.detail)


@pytest.mark.parametrize("with_manifest", [True, False])
def test_status_does_not_list_it(tmp_path, capsys, with_manifest) -> None:
    paths = _box(tmp_path, with_manifest=with_manifest)
    run_status(paths)
    out = capsys.readouterr().out
    assert "myapp" in out
    assert SELF_TEST_PROJECT not in out
    run_status(paths, as_json=True)
    rows = json.loads(capsys.readouterr().out)
    assert SELF_TEST_PROJECT not in json.dumps(rows)


def test_container_update_builds_no_target_for_it(tmp_path) -> None:
    """A container-update during a self-test must not pull or restart its canary."""
    from boxmunge.container_update_targets import build_targets
    paths = _box(tmp_path, with_manifest=True)
    names = [t.name for t in build_targets(paths, {"security": {"cooldown_hours": 24}})]
    assert SELF_TEST_PROJECT not in names
    assert "myapp" in names


def test_the_dashboard_list_matches_status(tmp_path) -> None:
    from boxmunge.tui.data import load_all_project_status
    paths = _box(tmp_path, with_manifest=True)
    assert [p.name for p in load_all_project_status(paths)] == ["myapp"]


def test_security_profiles_lists_only_the_normal_project(tmp_path) -> None:
    from boxmunge.health_checks.security import check_security_profiles
    paths = _box(tmp_path, with_manifest=True)
    for name in ("myapp", SELF_TEST_PROJECT):
        manifest = paths.project_manifest(name)
        data = yaml.safe_load(manifest.read_text())
        data["security"] = {"profile": "off", "reason": "legacy service"}
        manifest.write_text(yaml.safe_dump(data))
    check = check_security_profiles(paths)
    assert check.status == "warn" and "myapp/web: legacy service" in check.detail
    assert SELF_TEST_PROJECT not in check.detail


def test_cve_suppress_targets_list_only_the_normal_projects_findings(tmp_path) -> None:
    from boxmunge.commands.security_suppress_targets import all_currently_quarantining_cves
    paths = _box(tmp_path, with_manifest=True)
    for name, cve in (("myapp", "CVE-2026-1234"), (SELF_TEST_PROJECT, "CVE-2026-5678")):
        state = paths.project_scan_state(name)
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps({"decisions": [{"findings": [{
            "cve_id": cve, "disposition": "quarantine", "effective_severity": "High",
        }]}]}))
    assert all_currently_quarantining_cves(paths) == (["CVE-2026-1234"], [])


def test_unlinked_projects_lists_only_the_normal_project(tmp_path) -> None:
    from boxmunge.git_layout import unlinked_projects
    paths = _box(tmp_path, with_manifest=True)
    for name in ("myapp", SELF_TEST_PROJECT):
        (paths.project_dir(name) / "repo").mkdir()
        manifest = paths.project_manifest(name)
        data = yaml.safe_load(manifest.read_text())
        data["source"] = "git"
        manifest.write_text(yaml.safe_dump(data))
    problems = unlinked_projects(paths)
    assert list(problems) == ["myapp"]
    assert "not a link into repo/" in problems["myapp"]


def test_upgrade_scan_skips_the_canary_without_reserved_name_advice(tmp_path, capsys) -> None:
    from boxmunge.commands.upgrade_steps import _project_dirs
    paths = _box(tmp_path, with_manifest=True)
    assert [p.name for p in _project_dirs(paths)] == ["myapp"]
    assert SELF_TEST_PROJECT not in capsys.readouterr().err
    assert not paths.log_file.exists()


def test_staging_teardown_skips_the_canary_without_reserved_name_advice(
        tmp_path, monkeypatch, capsys) -> None:
    from boxmunge.commands import staging_teardown_cmd as teardown
    paths = _box(tmp_path, with_manifest=True)
    torn_down = []
    monkeypatch.setattr(teardown, "has_slot", lambda *a: True)
    monkeypatch.setattr(teardown, "_tear_down",
                        lambda p, name, reason: torn_down.append(name))
    monkeypatch.setattr(teardown, "notify", lambda *a, **kw: True)
    assert teardown.run_staging_teardown_all(paths, "platform-rollback") == 0
    assert torn_down == ["myapp"]
    assert SELF_TEST_PROJECT not in capsys.readouterr().err + paths.log_file.read_text()


def test_retention_skips_the_canarys_snapshots(tmp_path) -> None:
    from datetime import datetime, timezone

    from boxmunge.retention.snapshots import collect_local
    paths = _box(tmp_path, with_manifest=True)
    for name, stamp in (("myapp", "2026-12-01T020000"),
                        (SELF_TEST_PROJECT, "2026-11-01T020000")):
        backups = paths.project_backups(name)
        backups.mkdir()
        (backups / f"{name}-{stamp}-abcdef01-manual.tar.gz.age").touch()
    # Preserve the existing refusal to follow project directory links.
    (paths.projects / "linked").symlink_to(paths.project_dir("myapp"), target_is_directory=True)
    [row] = collect_local(paths, None, datetime(2026, 12, 10, tzinfo=timezone.utc))
    assert row.oldest == row.newest == datetime(2026, 12, 1, 2, tzinfo=timezone.utc)


def test_deploy_directories_skip_the_canary(tmp_path) -> None:
    from boxmunge.deploy_dirs import deploy_dirs
    paths = _box(tmp_path, with_manifest=True)
    for name in ("myapp", SELF_TEST_PROJECT):
        (paths.project_dir(name) / "security").mkdir()
    (paths.projects / "linked").symlink_to(paths.project_dir("myapp"), target_is_directory=True)
    assert [p for p in deploy_dirs(paths) if p.is_relative_to(paths.projects)] == [
        paths.project_dir("myapp") / "security"]


def test_missing_projects_is_empty_but_a_file_raises(tmp_path) -> None:
    paths = BoxPaths(tmp_path)
    assert project_dirs(paths) == []
    paths.projects.write_text("not a directory")
    with pytest.raises(NotADirectoryError):
        project_dirs(paths)


def test_upgrade_scan_leaves_installed_plugins_to_plugin_heal(tmp_path, monkeypatch) -> None:
    """A plugin's runtime is root's and regenerated by plugin heal; the
    ordinary project overlay step would replace its private ingress."""
    from boxmunge import plugin_store
    from boxmunge.commands.upgrade_steps import _project_dirs
    paths = _box(tmp_path, with_manifest=True)
    plugin = paths.project_dir("dashboard")
    plugin.mkdir()
    (plugin / "manifest.yml").write_text(paths.project_manifest("myapp").read_text()
                                         .replace("myapp", "dashboard"))
    monkeypatch.setattr(plugin_store, "installed", lambda paths: {"dashboard": object()})
    assert [p.name for p in _project_dirs(paths)] == ["myapp"]
    monkeypatch.setattr(plugin_store, "installed", lambda paths: {})
    assert "dashboard" in [p.name for p in _project_dirs(paths)]
