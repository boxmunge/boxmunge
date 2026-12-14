# SPDX-License-Identifier: Apache-2.0
"""Root cleanup works before UI setup and recreates missing record storage."""
import json
import os
import stat

import pytest

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_snapshot import clear_project, publish
from boxmunge.plugin_root_flags import RootFlags
from tests.test_plugin_consent_snapshot import active


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def test_cleanup_before_ui_setup_leaves_migration_unblocked(paths):
    from boxmunge.userns.ui_state import require_no_ui_state
    clear_project(paths, "shop")
    assert not paths.audit_log.exists()
    assert not (paths.config / "ui-state").exists()
    assert not (paths.config / "plugin-access.yml").exists()
    assert not (paths.config / "plugin-root-flags.yml").exists()
    require_no_ui_state(paths)


def test_root_cleanup_recreates_missing_log_and_clears_all_consent(paths, monkeypatch):
    from tests.api.fake_attr import install
    attr = install(monkeypatch)
    active(paths, {"allow": {"dashboard": "manage"}})
    publish(paths, "shop")
    BoxConsent.add(paths, "shop", "dashboard", "manage", "root")
    RootFlags.grant_sensitive(paths, "shop", "dashboard", "project.logs")
    (paths.state / "projects.txt").write_text("")
    paths.audit_log.unlink()
    clear_project(paths, "shop")
    assert not (paths.config / "plugin-consent/shop.json").exists()
    assert "shop" not in BoxConsent.load(paths).entries
    assert "shop" not in RootFlags.load(paths).sensitive
    record = json.loads(paths.audit_log.read_text())
    assert record["action"] == "plugin-consent.remove" and record["outcome"] == "succeeded"
    assert stat.S_IMODE(paths.audit_log.stat().st_mode) == 0o640
    assert attr.append_only(paths.audit_log)
