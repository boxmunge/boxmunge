# SPDX-License-Identifier: Apache-2.0
"""Health names the same exact Compose conflicts as admission/readiness."""
import pytest

from boxmunge.health_checks.registry import check_registry_drift
from boxmunge.platform_names import compose_project_collision


@pytest.mark.parametrize("name", ["caddy", "system", "boxmunge-gate"])
def test_health_reports_compose_collisions_outside_the_platform_prefix(paths, monkeypatch, name):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {"dashboard": object()})
    (paths.state / "projects.txt").write_text(name + "\n")
    collision = compose_project_collision(paths, name)
    check = check_registry_drift(paths)
    assert check.status == "ok"
    assert collision.message in check.detail
    assert collision.remedy in check.detail
    assert "keeps working" not in check.detail


def test_health_does_not_recommend_renaming_an_ordinary_noncolliding_project(paths):
    (paths.state / "projects.txt").write_text("myapp\n")
    check = check_registry_drift(paths)
    assert check.status == "ok"
    assert check.detail == "awaiting first deploy: myapp"


@pytest.mark.parametrize("name", ["dashboard", "boxmunge-dashboard"])
def test_health_skips_a_plugins_own_registration(paths, monkeypatch, name):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _: {name: object()})
    (paths.state / "projects.txt").write_text(name + "\n")
    check = check_registry_drift(paths)
    assert check.status == "ok"
    assert "migration" not in check.detail
    assert "reserved" not in check.detail
    assert "keeps working" not in check.detail
