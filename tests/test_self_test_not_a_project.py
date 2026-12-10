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
