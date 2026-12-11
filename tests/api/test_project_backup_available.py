# SPDX-License-Identifier: Apache-2.0
"""Project details and the backup action use the same availability rule."""
from types import SimpleNamespace

import pytest

from boxmunge.api.actions.operate_runtime import _backup_check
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
