# SPDX-License-Identifier: Apache-2.0
"""Access file failures and dangling names stay visible in health."""
import json
import os

import pytest

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent


@pytest.fixture(autouse=True)
def root_owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {"dashboard": object()})


def health(paths):
    from boxmunge.health_checks.plugin_access import check_plugin_access
    return check_plugin_access(paths)


def test_absent_access_file_with_plugin_installed_health_gives_command(paths):
    check = health(paths)
    assert check.status == "error"
    assert "plugins have no access" in check.detail.lower()
    assert "sudo boxmunge-server plugin access init" in check.detail


@pytest.mark.parametrize("name", ["plugin-access.yml", "plugin-policy.yml"])
def test_corrupt_access_or_policy_file_health_says_so(paths, name):
    BoxConsent.create_empty(paths)
    (paths.config / name).write_text("version: broken\n")
    check = health(paths)
    assert check.status == "error" and name in check.detail


def test_absent_access_without_plugins_is_healthy(paths, monkeypatch):
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: {})
    assert health(paths).status == "ok"


def test_missing_snapshot_fails_closed_with_health_warning(paths):
    BoxConsent.create_empty(paths)
    (paths.state / "projects.txt").write_text("shop\n")
    check = health(paths)
    assert check.status == "warn"
    assert "shop.json" in check.detail


def test_unreadable_snapshot_warns(paths):
    BoxConsent.create_empty(paths)
    (paths.state / "projects.txt").write_text("shop\n")
    directory = paths.config / "plugin-consent"
    directory.mkdir(mode=0o755)
    (directory / "shop.json").write_text("{")
    check = health(paths)
    assert check.status == "warn" and "shop.json" in check.detail


def test_dangling_plugin_and_project_consent_warns(paths):
    BoxConsent.add(paths, "gone-project", "gone-plugin", "observe", "root consent")
    directory = paths.config / "plugin-consent"
    directory.mkdir(mode=0o755)
    (directory / "former-project.json").write_text(json.dumps({"release_id": "release-1", "consent": {"allow": {"former-plugin": "observe"}}}))
    (directory / "former-project.json").chmod(0o644)
    check = health(paths)
    assert check.status == "warn"
    for name in ("gone-project", "gone-plugin", "former-project", "former-plugin"):
        assert name in check.detail
