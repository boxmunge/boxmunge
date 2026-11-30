# SPDX-License-Identifier: Apache-2.0
"""A project may only lengthen the cooldown (SHELL-03): a release whose
manifest sets security.cooldown_hours below the host's is refused, and one
already installed is ignored by the nightly, with a warning in the views."""
from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import patch

import pytest
import yaml

from boxmunge.api.dev.fixture import make_fixture
from boxmunge.intake import IntakeError, cooldown_floor_check

NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


@pytest.fixture
def box(tmp_path):
    paths = make_fixture(tmp_path / "box", now=NOW)
    paths.config_file.write_text(paths.config_file.read_text()
                                 + "security: {cooldown_hours: 24}\n")
    return paths


def _install_cooldown(box, hours: int) -> None:
    path = box.project_manifest("shop")
    manifest = yaml.safe_load(path.read_text())
    manifest.setdefault("security", {})["cooldown_hours"] = hours
    path.write_text(yaml.safe_dump(manifest))


def test_a_release_lowering_the_cooldown_is_refused_naming_both_values(box) -> None:
    with pytest.raises(IntakeError) as refused:
        cooldown_floor_check(box, {"security": {"cooldown_hours": 0}})
    message = str(refused.value)
    assert "security.cooldown_hours: 0" in message and "this box's 24" in message
    assert f"lower it in {box.config_file} (the operator) instead" in message


@pytest.mark.parametrize("manifest", [{}, {"security": {"cooldown_hours": 24}},
                                      {"security": {"cooldown_hours": 72}}])
def test_raising_or_leaving_it_is_accepted(box, manifest) -> None:
    cooldown_floor_check(box, manifest)


def test_no_project_value_needs_no_host_config(tmp_path) -> None:
    from boxmunge.paths import BoxPaths
    cooldown_floor_check(BoxPaths(root=tmp_path / "none"), {"security": {}})


def test_the_host_turning_it_off_lets_a_project_say_0(box) -> None:
    box.config_file.write_text(box.config_file.read_text().replace(
        "cooldown_hours: 24", "cooldown_hours: 0"))
    cooldown_floor_check(box, {"security": {"cooldown_hours": 0}})


def test_validate_release_tree_refuses_it(box, tmp_path) -> None:
    from boxmunge.intake import validate_release_tree
    tree = tmp_path / "release"
    tree.mkdir()
    manifest = yaml.safe_load(box.project_manifest("shop").read_text())
    manifest.setdefault("security", {})["cooldown_hours"] = 6
    (tree / "manifest.yml").write_text(yaml.safe_dump(manifest))
    (tree / "compose.yml").write_text("services: {}\n")
    with pytest.raises(IntakeError, match="security.cooldown_hours: 6 in the manifest"):
        validate_release_tree(tree, "shop", box, component="deploy")


def test_the_nightly_uses_the_host_value_for_an_installed_lower_one(box) -> None:
    from boxmunge.config import load_config
    from boxmunge.container_update_targets import build_project_target
    _install_cooldown(box, 0)
    with patch("boxmunge.container_update_targets.classify"):
        target = build_project_target(box, load_config(box), box.project_dir("shop"))
    assert target.cooldown_hours == 24


def test_views_warn_once_for_an_installed_lower_value(box, capsys) -> None:
    from boxmunge.commands.supply_chain_cmd import run_view
    _install_cooldown(box, 0)
    run_view(box, "shop", as_json=False)
    err = capsys.readouterr().err
    assert err.count("WARNING: shop: security.cooldown_hours: 0") == 1
    assert "24h applies" in err
    run_view(box, None, as_json=False)
    assert capsys.readouterr().err.count("WARNING: shop: security.cooldown_hours: 0") == 1


def test_status_warns_once_for_an_installed_lower_value(box, capsys) -> None:
    from boxmunge.commands.status import run_status
    _install_cooldown(box, 0)
    run_status(box)
    assert capsys.readouterr().err.count("WARNING: shop: security.cooldown_hours: 0") == 1


def test_validate_reports_an_installed_lower_value(box) -> None:
    from boxmunge.commands.validate import gather_validation
    _install_cooldown(box, 0)
    errors = gather_validation("shop", box).errors
    assert any("security.cooldown_hours: 0 in the manifest" in e for e in errors)
