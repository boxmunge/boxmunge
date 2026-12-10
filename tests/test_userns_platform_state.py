# SPDX-License-Identifier: Apache-2.0
"""Migration and rollback refuse plugin, UI and app-key state before shifting."""
import os

import pytest
import yaml

from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.userns import preflight as pf
from boxmunge.userns.inventory import Inventory
from boxmunge.userns.preflight_checks import Report


@pytest.fixture
def lifecycle(paths, monkeypatch):
    paths.config_file.write_text('hostname: box\nbackup_remote: "remote:box"\n')
    monkeypatch.setattr("boxmunge.plugin_store.PluginStore",
                        lambda supplied: PluginGrants(supplied, owner=os.getuid()))
    inv = Inventory("overlay2", "", "/var/lib/docker", "29.9.0")

    def check(forward):
        report = Report()
        pf._lifecycle(paths, inv, report, forward=forward)
        return report
    return check


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
@pytest.mark.parametrize("phase", ["installing", "active", "failed", "removing"])
def test_plugin_grants_in_every_phase_block_userns_changes(paths, lifecycle, forward, phase):
    entry = {"revision": "test", "grant": {"myapp": "observe"}, "host": "ui.example.com",
             "uid": 62000, "phase": phase}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump({
        "version": 1, "plugins": {"dashboard": entry}}))
    report = lifecycle(forward)
    assert not report.ok
    assert any("plugins or grants exist (dashboard)" in refusal
               and "plugin remove NAME" in refusal for refusal in report.refusals)


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
@pytest.mark.parametrize("name", [
    "config/ui.json", "config/ui-admission.key", "config/ui-admission.pub",
    "config/ui-proof.key", "config/ui-proxy.key", "config/plugins.yml",
    "config/ui-state", "gate/runtime", "projects/.boxmunge-plugin-provision",
    "caddy/sites/boxmunge-ui.conf",
])
def test_each_teardown_path_blocks_userns_changes(paths, lifecycle, forward, name):
    path = paths.root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if name.endswith(("ui-state", "runtime", "provision")):
        path.mkdir()
    else:
        path.write_text("version: 1\nplugins: {}\n" if name.endswith("plugins.yml") else "partial")
    report = lifecycle(forward)
    assert any(str(path) in refusal and "ui teardown" in refusal for refusal in report.refusals)


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
@pytest.mark.parametrize("name", ["myapp.key", "myapp.retained.json", "partial"])
def test_any_app_key_entry_blocks_userns_changes(paths, lifecycle, forward, name):
    directory = paths.config / "app-keys"
    directory.mkdir()
    (directory / name).touch()
    report = lifecycle(forward)
    assert any(name in refusal and "ui app-keys remove PROJECT" in refusal
               for refusal in report.refusals)


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
def test_empty_app_key_directory_does_not_block_userns_changes(paths, lifecycle, forward):
    (paths.config / "app-keys").mkdir()
    assert lifecycle(forward).ok


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
def test_unreadable_plugin_record_is_a_preflight_refusal(paths, lifecycle, forward):
    (paths.config / "plugins.yml").write_text("[")
    assert any("cannot check plugins or grants" in refusal and "plugin remove" in refusal
               for refusal in lifecycle(forward).refusals)


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
def test_dangling_ui_record_is_a_preflight_refusal(paths, lifecycle, forward):
    path = paths.config / "ui.json"
    path.symlink_to(paths.root / "missing-ui.json")
    assert any(str(path) in refusal and "ui teardown" in refusal
               for refusal in lifecycle(forward).refusals)


@pytest.mark.parametrize("forward", [True, False], ids=["migration", "rollback"])
def test_symlink_app_key_directory_is_a_preflight_refusal(paths, lifecycle, forward):
    (paths.config / "app-keys").symlink_to(paths.root / "missing-app-keys")
    assert any("cannot check app keys" in refusal and "ui app-keys remove" in refusal
               for refusal in lifecycle(forward).refusals)
