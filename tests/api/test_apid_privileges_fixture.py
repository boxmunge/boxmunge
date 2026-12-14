# SPDX-License-Identifier: Apache-2.0
"""The mapped-peer integration fixture supplies current consent state."""
import pytest

from boxmunge.api.plugin_catalog import entry_for
from boxmunge.api.plugin_permissions import enforce
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.result import ActionError
from boxmunge.manifest import load_manifest
from tests.api import test_plugin_access_enforcement as _enforcement

installed = _enforcement.installed  # the shared pytest fixture
from tests.integration.apid_privileges_fixture import setup_access


def test_peer_access_fixture_uses_consent_for_catalogue(installed, paths, monkeypatch):
    app, _, _ = installed
    grants = app._invoker._authorization.grants
    monkeypatch.setattr("boxmunge.plugin_store.PluginStore",
                        lambda paths: PluginGrants(paths, owner=grants.owner))
    (paths.config / "plugin-access.yml").unlink()
    setup_access(paths)
    invoker = app._invoker
    grant = invoker._authorization.grants.get("dashboard")
    enforce(paths, grant, "health.get", {})
    expected = {
        "app.catalog": {"myapp": "observe", "other": "observe"},
        "app.action": {"myapp": "operate"},
        "project.pause": {"myapp": "manage"},
    }
    for name, projects in expected.items():
        entry = entry_for(paths, grant, invoker._registry.get(name))
        assert entry is not None, name
        assert entry["project_tiers"] == projects
    catalogue = {entry["name"]: entry for entry in invoker.catalog(grant.principal)}
    assert catalogue["project.pause"]["project_tiers"] == {"myapp": "manage"}
    assert catalogue["project.get"]["project_tiers"] == {"myapp": "observe", "other": "observe"}
    assert "health.get" in catalogue and "security.summary" not in catalogue
    for name, params in (("app.action", {"project": "other"}),
                         ("app.action", {"project": "unlisted"}),
                         ("project.pause", {"project": "other"}),
                         ("security.summary", {})):
        with pytest.raises(ActionError) as caught:
            enforce(paths, grant, name, params)
        assert caught.value.http_status == 403
    for project in ("myapp", "other"):
        load_manifest(paths.project_manifest(project))
