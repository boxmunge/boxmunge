# SPDX-License-Identifier: Apache-2.0
"""Consent follows explicit publication of the active release."""
import json
import os
import stat

import pytest

from boxmunge import plugin_policy
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_consent_snapshot import (
    SnapshotUnavailable, publish, read_snapshot, remove, snapshot_projects,
)


@pytest.fixture(autouse=True)
def fake_root(monkeypatch):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())


def active(paths, plugins=None, release="release-one"):
    project = paths.project_dir("shop")
    project.mkdir(parents=True, exist_ok=True)
    paths.deploy_state.mkdir(parents=True, exist_ok=True)
    paths.project_deploy_state("shop").write_text(json.dumps({"current_ref": release}))
    (project / ".releases").mkdir(exist_ok=True)
    (project / ".releases/live.json").write_text(json.dumps({"ref": release}))
    manifest = {"schema": 4, "name": "shop"}
    if plugins is not None:
        manifest["plugins"] = plugins
    (project / "manifest.yml").write_text(json.dumps(manifest))
    return project


def test_consent_follows_deployed_release_and_rollback_restores_prior(paths):
    active(paths, {"allow": {"dashboard": "observe"}})
    publish(paths, "shop")
    assert read_snapshot(paths, "shop") == ("release-one", parse_project_consent({"allow": {"dashboard": "observe"}}))
    active(paths, {"allow": {"dashboard": "operate"}}, "release-two")
    publish(paths, "shop")
    assert read_snapshot(paths, "shop")[1].allow["dashboard"] == "operate"
    active(paths, {"allow": {"dashboard": "observe"}})
    publish(paths, "shop")
    assert read_snapshot(paths, "shop")[0] == "release-one"
    assert read_snapshot(paths, "shop")[1].allow["dashboard"] == "observe"


def test_live_manifest_edit_without_deploy_has_no_effect(paths):
    project = active(paths, {"allow": {"dashboard": "observe"}})
    publish(paths, "shop")
    (project / "manifest.yml").write_text('plugins: {allow: {dashboard: operate}}')
    assert read_snapshot(paths, "shop")[1].allow["dashboard"] == "observe"
    from boxmunge.api.plugin_consent_source import consent_for
    assert consent_for(paths, "shop").allow["dashboard"] == "observe"


def test_empty_consent_snapshot_owner_and_modes(paths):
    active(paths)
    publish(paths, "shop")
    file = paths.config / "plugin-consent/shop.json"
    assert read_snapshot(paths, "shop")[1] == parse_project_consent(None)
    assert stat.S_IMODE(file.stat().st_mode) == 0o644
    assert file.stat().st_uid == plugin_policy.OWNER
    assert stat.S_IMODE(file.parent.stat().st_mode) == 0o755
    assert file.parent.stat().st_uid == plugin_policy.OWNER
    assert snapshot_projects(paths) == ["shop"]


def test_project_delete_removes_snapshot_and_box_entries_for_project(paths):
    active(paths, {"allow": {"dashboard": "operate"}})
    publish(paths, "shop")
    BoxConsent.add(paths, "shop", "dashboard", "operate", "root")
    BoxConsent.add(paths, "other", "dashboard", "observe", "root")
    remove(paths, "shop")
    assert not (paths.config / "plugin-consent/shop.json").exists()
    assert "shop" not in BoxConsent.load(paths).entries
    assert "other" in BoxConsent.load(paths).entries
    remove(paths, "shop")


def test_recreated_project_starts_without_custom_consent(paths):
    active(paths, {"allow": {"dashboard": "operate"}})
    publish(paths, "shop")
    BoxConsent.add(paths, "shop", "dashboard", "operate", "root")
    remove(paths, "shop")
    active(paths, release="new-project")
    publish(paths, "shop")
    assert not read_snapshot(paths, "shop")[1].allow
    assert "shop" not in BoxConsent.load(paths).entries


@pytest.mark.parametrize("operation", [publish, remove])
def test_snapshot_changes_require_root(paths, monkeypatch, operation):
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    with pytest.raises(PermissionError, match="root"):
        operation(paths, "shop")


@pytest.mark.parametrize("component", ["manifest", "live", "state", "project", "releases", "deploy_dir", "state_dir", "projects_dir"])
def test_publish_refuses_symlinks_at_every_input(paths, tmp_path, component):
    project = active(paths)
    target = {"manifest": project / "manifest.yml", "live": project / ".releases/live.json",
              "state": paths.project_deploy_state("shop"), "project": project,
              "releases": project / ".releases", "deploy_dir": paths.deploy_state,
              "state_dir": paths.state, "projects_dir": paths.projects}[component]
    moved = tmp_path / "moved"
    target.rename(moved)
    target.symlink_to(moved)
    with pytest.raises((ValueError, OSError)):
        publish(paths, "shop")
    assert not (paths.config / "plugin-consent/shop.json").exists()


@pytest.mark.parametrize("kind", ["fifo", "hardlink", "oversize", "malformed", "bad_plugins"])
def test_publish_refuses_invalid_manifest_without_replacing_snapshot(paths, tmp_path, kind):
    project = active(paths, {"allow": {"dashboard": "observe"}})
    publish(paths, "shop")
    manifest = project / "manifest.yml"
    if kind == "fifo":
        manifest.unlink()
        os.mkfifo(manifest)
    elif kind == "hardlink":
        os.link(manifest, tmp_path / "second-name")
    elif kind == "oversize":
        manifest.write_bytes(b" " * (1024 * 1024 + 1))
    elif kind == "malformed":
        manifest.write_text("[")
    else:
        manifest.write_text('plugins: {allow: {"*": operate}}')
    with pytest.raises((ValueError, OSError)):
        publish(paths, "shop")
    assert read_snapshot(paths, "shop")[1].allow["dashboard"] == "observe"


def test_publish_refuses_installed_release_before_active_switch(paths):
    project = active(paths)
    (project / ".releases/live.json").write_text('{"ref":"pending"}')
    with pytest.raises(ValueError, match="active|installed"):
        publish(paths, "shop")


def test_git_manifest_is_read_through_recorded_target_not_live_symlink(paths):
    project = active(paths)
    paths.project_deploy_state("shop").write_text(json.dumps({"current_ref": "a" * 40, "git_manifest": "deploy/uat/manifest.yml"}))
    (project / ".releases/live.json").unlink()
    manifest = project / "repo/deploy/uat/manifest.yml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text("plugins: {allow: {dashboard: observe}}")
    (project / "manifest.yml").unlink()
    (project / "manifest.yml").symlink_to("repo/deploy/uat/manifest.yml")
    publish(paths, "shop")
    assert read_snapshot(paths, "shop")[0] == "a" * 40
    assert read_snapshot(paths, "shop")[1].allow["dashboard"] == "observe"


@pytest.mark.parametrize("component", ["repo", "deploy", "uat", "manifest.yml"])
def test_git_manifest_refuses_links_at_every_recorded_target_component(paths, tmp_path, component):
    project = active(paths)
    paths.project_deploy_state("shop").write_text(json.dumps({"current_ref": "a" * 40, "git_manifest": "deploy/uat/manifest.yml"}))
    (project / ".releases/live.json").unlink()
    manifest = project / "repo/deploy/uat/manifest.yml"
    manifest.parent.mkdir(parents=True)
    manifest.write_text("plugins: {allow: {dashboard: observe}}")
    target = {"repo": project / "repo", "deploy": project / "repo/deploy", "uat": manifest.parent,
              "manifest.yml": manifest}[component]
    target.rename(tmp_path / "moved")
    target.symlink_to(tmp_path / "moved")
    with pytest.raises((OSError, ValueError)):
        publish(paths, "shop")
    assert not (paths.config / "plugin-consent/shop.json").exists()


@pytest.mark.parametrize("kind", ["missing", "symlink", "directory_link", "fifo", "hardlink", "bad_owner", "bad_mode", "oversize", "malformed", "bad_consent"])
def test_unavailable_snapshot_is_empty_at_api_and_names_file(paths, tmp_path, monkeypatch, kind):
    active(paths)
    publish(paths, "shop")
    file = paths.config / "plugin-consent/shop.json"
    if kind == "missing":
        file.unlink()
    elif kind == "symlink":
        file.unlink()
        file.symlink_to(tmp_path / "missing")
    elif kind == "directory_link":
        file.parent.rename(paths.config / "held")
        file.parent.symlink_to(paths.config / "held")
    elif kind == "fifo":
        file.unlink()
        os.mkfifo(file)
    elif kind == "hardlink":
        os.link(file, tmp_path / "extra")
    elif kind == "bad_owner":
        monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    elif kind == "bad_mode":
        file.chmod(0o666)
    elif kind == "oversize":
        file.write_bytes(b" " * (64 * 1024 + 1))
    elif kind == "malformed":
        file.write_text("[")
    else:
        file.write_text('{"release_id":"one","consent":{"allow":{"*":"operate"}}}')
    with pytest.raises(SnapshotUnavailable, match="shop.json"):
        read_snapshot(paths, "shop")
    from boxmunge.api.plugin_consent_source import consent_for
    assert consent_for(paths, "shop") == parse_project_consent(None)


def test_missing_snapshots_directory_lists_no_projects(paths):
    assert snapshot_projects(paths) == []


def test_snapshot_listing_reports_invalid_project_names(paths):
    active(paths)
    publish(paths, "shop")
    (paths.config / "plugin-consent/invalid.name.json").write_text("{}")
    with pytest.raises(SnapshotUnavailable, match="plugin-consent"):
        snapshot_projects(paths)


def test_plugin_consent_cli_is_root_only_and_uses_only_project(paths, monkeypatch):
    from boxmunge.commands import plugin_consent_cmd
    calls = []
    monkeypatch.setattr(plugin_consent_cmd, "BoxPaths", lambda: paths)
    monkeypatch.setattr(plugin_consent_cmd, "publish", lambda p, name: calls.append((p, name)))
    plugin_consent_cmd.cmd_plugin_consent(["publish", "shop"])
    assert calls == [(paths, "shop")]
    with pytest.raises(SystemExit) as exc:
        plugin_consent_cmd.cmd_plugin_consent(["publish", "shop", "/some/manifest.yml"])
    assert exc.value.code == 2
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid() + 1)
    with pytest.raises(PermissionError):
        plugin_consent_cmd.cmd_plugin_consent(["publish", "shop"])
