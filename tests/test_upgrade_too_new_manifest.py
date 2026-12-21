# SPDX-License-Identifier: Apache-2.0
"""A project whose stored manifest was written for a newer boxmunge (a
schema_version above the newest supported) is excluded from the upgrade, "left as is", and named with the
reason and the fix: its site and containers are untouched, and the upgrade
goes on for every other project. The dry run reports the same exclusion."""
from __future__ import annotations

from unittest.mock import patch

import pytest
import yaml

from boxmunge.commands import upgrade_cmd
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.upgrade_report import check_upgrade
from boxmunge.commands.upgrade_steps import restart_projects
from boxmunge.manifest import load_manifest
from boxmunge.project_registry import add_project
from boxmunge.upgrade_exclusions import apply_projects, notify_exclusions
from tests.bundle_helpers import manifest_text, place_bundle, tree_snapshot
from tests.stage_helpers import V1
from tests.txn_helpers import docker_off

P, OTHER = "myapp", "other"
ACTION = "upgrade boxmunge or redeploy a compatible manifest"
SCHEMA_4_ACTION = "redeploy the project with schema_version 5 (upgrading boxmunge will not help)"


def _deployed(paths, name: str, ulid: str) -> None:
    add_project(name, paths)
    place_bundle(paths, project=name, timestamp=V1,
                 files={"manifest.yml": manifest_text(name, ulid)})
    with docker_off():
        assert run_deploy(name, paths, ref=V1) == 0


def _schema_4(manifest: dict) -> str:
    manifest["schema_version"] = 4
    return "schema_version 4, which project manifests skip; use schema_version 5"


def _schema_6(manifest: dict) -> str:
    manifest["schema_version"] = 6
    return "schema_version 6, newer than this boxmunge supports (up to 5)"


@pytest.fixture(params=[_schema_4, _schema_6], ids=lambda f: f.__name__.strip("_"))
def box(request, paths):
    _deployed(paths, P, "01TESTULID0000000000000000")
    _deployed(paths, OTHER, "01TESTULID0000000000000001")
    path = paths.project_manifest(P)
    manifest = yaml.safe_load(path.read_text())
    reason = request.param(manifest)
    path.write_text(yaml.safe_dump(manifest, sort_keys=False))
    return paths, reason, SCHEMA_4_ACTION if manifest["schema_version"] == 4 else ACTION


def test_the_project_is_left_as_is_and_the_others_are_upgraded(box) -> None:
    paths, reason, action = box
    before = tree_snapshot(paths.project_dir(P))
    site = paths.project_caddy_site(P).read_text()
    _m, regen, excluded = apply_projects(paths)
    assert P in excluded.newer and P in excluded.names()
    assert regen.processed == [OTHER]
    assert tree_snapshot(paths.project_dir(P)) == before
    assert paths.project_caddy_site(P).read_text() == site
    why = excluded.newer[P]
    assert reason in why and why.endswith(action)
    assert excluded.by_cause()["newer_manifest"] == [P]
    assert f"Left {P} as it is" in paths.log_file.read_text()
    started: list[str] = []
    with patch("boxmunge.commands.upgrade_steps._restart_locked",
               lambda paths_, d, name, refused, result: started.append(name)):
        restart_projects(paths, refused={}, excluded=excluded.names())
    assert started == [OTHER]
    with patch("boxmunge.upgrade_exclusions.notify") as summary:
        notify_exclusions(paths, excluded)
    [call] = [c for c in summary.call_args_list if P in c.args[2]]
    assert call.kwargs["priority"] == 1 and why in call.args[2]


def test_the_upgrade_output_names_it_with_the_reason_and_the_fix(box, capsys) -> None:
    paths, reason, action = box
    with patch.object(upgrade_cmd, "caddy_reload"), \
            patch("boxmunge.upgrade_exclusions.notify"):
        upgrade_cmd._migrate_regenerate_reload(paths, 1, 6)
    out = capsys.readouterr().out
    [line] = [line for line in out.splitlines() if f"LEFT AS IS: {P}:" in line]
    assert reason in line and action in line


def test_the_dry_run_reports_the_same_exclusion(box) -> None:
    paths, reason, action = box
    dry = [line.text for line in check_upgrade(paths)]
    [line] = [line for line in dry if line.startswith(f"{P}:")]
    assert "will be left as is" in line and reason in line and action in line
    assert not any(line.startswith(f"{OTHER}:") and "left as is" in line for line in dry)


def test_a_stray_reserved_key_at_schema_3_is_not_excluded(paths) -> None:
    """Deployed earlier on 0.13.x and ignored: still loaded, regenerated and backed up."""
    _deployed(paths, P, "01TESTULID0000000000000000")
    path = paths.project_manifest(P)
    manifest = yaml.safe_load(path.read_text())
    manifest["identity"] = {}
    next(iter(manifest["services"].values()))["routes"][0]["gate"] = "required"
    path.write_text(yaml.safe_dump(manifest, sort_keys=False))
    assert load_manifest(path)["schema_version"] == 3
    _m, regen, excluded = apply_projects(paths)
    assert P not in excluded.names() and P not in excluded.newer
