# SPDX-License-Identifier: Apache-2.0
"""A schema_version 4 project manifest is refused on every path that
regenerates a project's Caddy site.

0.14 adds `identity:` and gated routes in schema 5; project schema 4 stays unassigned. A box rolled back to
0.13.x must fail closed: no path may render that project's site from a
manifest it half understands, which would serve gated routes publicly.
Each test stores a schema-4 manifest and asserts the path refuses and
writes no site file.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
import yaml

from boxmunge.intake import IntakeError, validate_release_tree
from boxmunge.manifest import ManifestError, load_manifest, validate_manifest
from boxmunge.paths import BoxPaths
from tests.deploy_helpers import mark_deployed
from tests.test_commands.cve_helpers import make_box

NAME = "demo"
V4 = {
    "schema_version": 4, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": NAME, "hosts": [f"{NAME}.example.com"], "identity": {},
    "services": {"web": {"port": 3000, "smoke": "x.sh",
                         "routes": [{"path": "/", "gate": "required"}]}},
}


@pytest.fixture
def box(tmp_path) -> BoxPaths:
    paths = make_box(tmp_path)
    paths.project_manifest(NAME).write_text(yaml.safe_dump(V4))
    mark_deployed(paths, NAME)  # as deployed: no bind-record refusal stands in for ours
    return paths


def _no_site(box: BoxPaths) -> None:
    assert not box.project_caddy_site(NAME).exists(), "a site was written from a schema-4 manifest"


def test_validate_refuses_schema_4() -> None:
    errors, _ = validate_manifest(V4, NAME)
    assert any("skip schema_version 4; use schema_version 5" in e for e in errors)


def test_stored_manifest_loader_refuses_schema_4(box) -> None:
    with pytest.raises(ManifestError, match=r"schema_version 4.*skip.*use schema_version 5"):
        load_manifest(box.project_manifest(NAME))


def test_schema_4_advice_is_to_redeploy_not_to_upgrade(box) -> None:
    from boxmunge.commands.upgrade_steps import too_new_manifest
    with pytest.raises(ManifestError) as exc:
        load_manifest(box.project_manifest(NAME))
    assert "Redeploy the project with schema_version 5" in str(exc.value)
    assert "pgrade boxmunge to use" not in str(exc.value)
    text = str(too_new_manifest(box, NAME))
    assert "redeploy the project with schema_version 5" in text and "upgrade boxmunge or" not in text


def test_schema_3_still_loads(box) -> None:
    v3 = {**V4, "schema_version": 3,
          "services": {"web": {"port": 3000, "smoke": "x.sh", "routes": [{"path": "/"}]}}}
    del v3["identity"]
    box.project_manifest(NAME).write_text(yaml.safe_dump(v3))
    assert load_manifest(box.project_manifest(NAME))["schema_version"] == 3


def test_resume_refuses(box, capsys) -> None:
    from boxmunge.commands import resume_cmd
    from boxmunge.pause import write_paused_state
    write_paused_state(NAME, box)
    with patch.object(resume_cmd, "prepare_caddy_config") as caddy, \
            patch.object(resume_cmd, "release_restart_policies") as release:
        assert resume_cmd.run_resume(NAME, box, yes=True) != 0
    assert "use schema_version 5" in capsys.readouterr().err
    caddy.assert_not_called()
    release.assert_not_called()
    _no_site(box)


def test_recover_refuses(box, capsys) -> None:
    from boxmunge.commands import recover_cmd
    from boxmunge.state import write_state
    write_state(box.project_health_state(NAME), {"status": "critical_stopped"})
    with patch.object(recover_cmd, "caddy_reload") as reload_, \
            patch.object(recover_cmd, "prepare_caddy_config") as caddy:
        assert recover_cmd.run_recover(NAME, box, yes=True) == 1
    assert "use schema_version 5" in capsys.readouterr().err
    caddy.assert_not_called()
    reload_.assert_not_called()
    _no_site(box)


def test_quarantine_lift_refuses(box) -> None:
    from boxmunge.commands import quarantine_lift
    from boxmunge.cve.quarantine import QuarantineError
    with patch.object(quarantine_lift, "start_hold", return_value=None), \
            patch.object(quarantine_lift, "lift_quarantine") as lift, \
            pytest.raises(QuarantineError, match="use schema_version 5"):
        quarantine_lift.restore_from_quarantine(box, NAME, component="security-scan")
    lift.assert_not_called()
    _no_site(box)


def test_userns_bringup_project_refuses(box) -> None:
    from boxmunge.userns import bringup
    with patch.object(bringup, "caddy_reload") as reload_, \
            pytest.raises(ManifestError, match="use schema_version 5"):
        bringup._project(box, NAME, [], "userns")
    reload_.assert_not_called()
    _no_site(box)


def test_userns_bringup_maintenance_page_refuses(box) -> None:
    from boxmunge.userns import bringup
    with pytest.raises(ManifestError, match="use schema_version 5"):
        bringup._maintenance(box, NAME)
    _no_site(box)


def test_upgrade_leaves_the_project_as_is(box) -> None:
    """Excluded, not aborted: test_upgrade_too_new_manifest covers the rest."""
    from boxmunge.upgrade_exclusions import apply_projects
    box.project_caddy_site(NAME).write_text("old\n")
    _m, regen, excluded = apply_projects(box)
    assert NAME in excluded.newer and NAME not in regen.processed
    assert box.project_caddy_site(NAME).read_text() == "old\n"
    assert yaml.safe_load(box.project_manifest(NAME).read_text())["schema_version"] == 4


def test_deploy_stage_promote_intake_refuses(tmp_path) -> None:
    """Deploy, stage and promote render only a manifest that
    validate_release_tree passed; it runs validate_manifest on the file as written."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "manifest.yml").write_text(yaml.safe_dump(V4))
    (tree / "compose.yml").write_text("services:\n  web:\n    image: nginx\n")
    paths = make_box(tmp_path / "box", projects=())
    with pytest.raises(IntakeError, match="use schema_version 5"):
        validate_release_tree(tree, NAME, paths, "deploy")
    with pytest.raises(IntakeError, match="use schema_version 5"):
        validate_release_tree(tree, NAME, paths, "stage", staging=True)
