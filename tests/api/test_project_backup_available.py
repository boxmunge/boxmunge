# SPDX-License-Identifier: Apache-2.0
"""Project details and the backup action use the same availability rule."""
import os
from functools import partial
from types import SimpleNamespace

import pytest

from boxmunge.api.actions.operate_runtime import _backup_check
from boxmunge.plugin_store import PluginStore
from tests.api.test_actions_project import _call


@pytest.mark.parametrize("backup_type, plugin, data_limit, expected", [
    ("none", False, None, False),
    ("none", True, 268435456, True),
    ("none", True, None, False),
    ("custom", False, None, True),
])
def test_details_and_action_agree(fixture_paths, monkeypatch, backup_type, plugin,
                                  data_limit, expected):
    paths = fixture_paths
    paths.project_manifest("blog").write_text(
        f"schema_version: 3\nproject: blog\nbackup:\n  type: {backup_type}\n")
    registrations = {"blog": SimpleNamespace(data_limit_bytes=data_limit)} if plugin else {}
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda paths: registrations)
    detail = _call(paths, "project.get", {"project": "blog"})
    assert detail["backup_type"] == backup_type
    assert detail["backup_available"] is expected
    assert (_backup_check({"project": "blog"}, paths) is None) is expected


@pytest.fixture(params=["unreadable", "yaml", "mapping"])
def unknown_registrations(fixture_paths, monkeypatch, request):
    paths = fixture_paths
    paths.project_manifest("blog").write_text(
        "schema_version: 3\nproject: blog\nbackup:\n  type: none\n")
    # Exercise the real reader with files owned by the test runner.
    monkeypatch.setattr("boxmunge.plugin_store.PluginStore",
                        partial(PluginStore, owner=os.getuid()))
    registry = paths.config / "plugins.yml"
    if request.param == "unreadable":
        registry.mkdir()
    else:
        registry.write_text("plugins: [" if request.param == "yaml" else "[]")
    return paths


def test_project_get_with_unknown_registrations(unknown_registrations):
    detail = _call(unknown_registrations, "project.get", {"project": "blog"})
    assert detail["backup_type"] == "none"
    assert detail["backup_available"] is True


def test_backup_check_with_unknown_registrations(unknown_registrations):
    assert _backup_check({"project": "blog"}, unknown_registrations) is None
