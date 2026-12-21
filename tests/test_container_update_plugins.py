# SPDX-License-Identifier: Apache-2.0
"""Container update of plugin projects.

A source-built plugin runs a bare local image ID, which no registry serves:
the update never probes or pulls it. A registry plugin is pinned by digest
in the compose.yml the plugin lifecycle writes; the lifecycle records that
digest in the ledger (supply_chain.plugin_release), so a plugin moved to a
new release by the platform is no drift, while a container running any
other image still is.
"""
from unittest.mock import MagicMock

import pytest
import yaml

import boxmunge.container_update as cu
from boxmunge.commands.container_update_cmd import update_project
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, read_ledger, update_ledger
from boxmunge.supply_chain.plugin_release import record_plugin_release
from tests.container_update_fakes import DigestDocker, T0, digest, image_id
from tests.deploy_helpers import mark_deployed

REPO = "ghcr.io/example/dashboard-starter"
LOCAL_ID = "sha256:" + "6" * 64


@pytest.fixture
def paths(tmp_path):
    p = BoxPaths(root=tmp_path / "bm")
    p.config.mkdir(parents=True)
    p.projects.mkdir(parents=True)
    p.caddy.mkdir(parents=True)
    p.config_file.write_text("hostname: t\n")
    return p


def _plugin(paths, name, image):
    """A plugin project as plugin_backend.provision publishes it."""
    pdir = paths.project_dir(name)
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "manifest.yml").write_text(yaml.safe_dump({
        "schema_version": 4, "project": name, "plugin": {"name": name},
        "services": {"ui": {"port": 8000, "internal": True}}}))
    (pdir / "compose.yml").write_text(yaml.safe_dump(
        {"services": {"ui": {"image": image, "pull_policy": "never"}}}))
    mark_deployed(paths, name)


def _target(paths, name):
    return UpdateTarget(name=name, project_dir=paths.project_dir(name),
                        compose_files=["compose.yml"], strategy="leave_broken",
                        has_backup=False, cooldown_hours=0)


class TestSourceBuiltPlugin:
    def test_local_image_id_is_never_probed_or_pulled(self, paths, monkeypatch,
                                                       fake_containers):
        from boxmunge.container_update_targets import read_target_state
        _plugin(paths, "tinyplug", LOCAL_ID)
        fake_containers.run("tinyplug", "ui", LOCAL_ID)
        # What grandfathering left on boxes before this fix: "not yet identified".
        update_ledger(paths, "tinyplug", lambda _: Ledger("tinyplug", {"ui": Entry(
            ref=LOCAL_ID, repository="docker.io/library/sha256", approved=None,
            image_id=LOCAL_ID, seen=(), last_failed=None, verified=None)}, {}))
        run = MagicMock()
        monkeypatch.setattr("boxmunge.docker_run.run", run)
        assert cu.image_services(_target(paths, "tinyplug")) == {}
        result = update_project(paths, _target(paths, "tinyplug"), dry_run=False)
        assert result["status"] == "no_change", result["reason"]
        run.assert_not_called()
        assert read_target_state(paths, "tinyplug")["last_status"] == "no_change"

    def test_provision_record_drops_entries_for_a_local_image(self, paths):
        update_ledger(paths, "tinyplug", lambda _: Ledger("tinyplug", {"ui": Entry(
            ref=LOCAL_ID, repository="docker.io/library/sha256", approved=None,
            image_id=LOCAL_ID, seen=(), last_failed=None, verified=None)}, {}))
        record_plugin_release(paths, "tinyplug", "ui", LOCAL_ID, T0)
        assert read_ledger(paths, "tinyplug").services == {}


@pytest.fixture
def dashboard(paths, monkeypatch, fake_containers):
    """The registry starter, installed at release 1 by the plugin lifecycle."""
    ref = f"{REPO}@{digest(1)}"
    _plugin(paths, "dashboard", ref)
    docker = DigestDocker(monkeypatch, fake_containers, paths, "dashboard", {"ui": ref})
    record_plugin_release(paths, "dashboard", "ui", ref, T0)
    return docker


def _move_to(paths, docker, fake_containers, n):
    """The platform (starter update, `ui enable`, plugin install) installs
    release n: its pull, the compose.yml provision writes, the record it
    makes, and the container it starts."""
    ref = f"{REPO}@{digest(n)}"
    docker.store[ref] = image_id(n)
    _plugin(paths, "dashboard", ref)
    record_plugin_release(paths, "dashboard", "ui", ref, T0)
    fake_containers.remove("dashboard")
    fake_containers.run("dashboard", "ui", image_id(n))


class TestRegistryPlugin:
    def test_record_approves_the_pinned_digest_by_compose(self, paths, dashboard):
        entry = read_ledger(paths, "dashboard").services["ui"]
        assert (entry.approved.digest, entry.approved.how) == (digest(1), "compose")
        assert entry.repository == REPO

    def test_platform_move_to_a_new_release_is_no_drift(self, paths, dashboard,
                                                        fake_containers):
        _move_to(paths, dashboard, fake_containers, 3)
        result = cu.update_target_locked(paths, _target(paths, "dashboard"))
        assert result["status"] == "no_change", result["reason"]
        assert result["drift"] == []
        assert dashboard.pulls() == [] and dashboard.ups == 0
        assert not [a for a in dashboard.argv if "imagetools" in a]
        entry = read_ledger(paths, "dashboard").services["ui"]
        assert (entry.approved.digest, entry.image_id) == (digest(3), image_id(3))

    def test_a_container_on_another_image_still_drifts(self, paths, dashboard,
                                                       fake_containers, monkeypatch):
        pushes = []
        monkeypatch.setattr(cu, "notify", lambda *a, **k: pushes.append(a) or True)
        dashboard.store["rogue:1"] = image_id(4)
        fake_containers.remove("dashboard")
        fake_containers.run("dashboard", "ui", image_id(4))
        result = cu.update_target_locked(paths, _target(paths, "dashboard"))
        assert result["status"] == "failed"
        assert result["reason"].startswith("digest_drift: ")
        assert pushes and pushes[0][1] == "dashboard: digest drift"

    def test_same_release_again_keeps_its_approval_time(self, paths, dashboard):
        later = T0.replace(year=2027)
        before = read_ledger(paths, "dashboard").services["ui"].approved
        record_plugin_release(paths, "dashboard", "ui", f"{REPO}@{digest(1)}", later)
        after = read_ledger(paths, "dashboard").services["ui"].approved
        assert after == Approval(digest(1), "compose", before.at)

    def test_an_unpinned_image_is_refused(self, paths):
        with pytest.raises(ValueError, match="not pinned by digest"):
            record_plugin_release(paths, "dashboard", "ui", f"{REPO}:1.0.0", T0)


def test_source_record_keeps_bases(paths):
    base = Entry(ref="alpine:3", repository="docker.io/library/alpine",
                 approved=Approval(digest(5), "deploy", T0), image_id=None, seen=(),
                 last_failed=None, verified=None)
    update_ledger(paths, "tinyplug", lambda _: Ledger("tinyplug", {}, {"ui": {"alpine:3": base}}))
    record_plugin_release(paths, "tinyplug", "ui", LOCAL_ID, T0)
    assert read_ledger(paths, "tinyplug").bases == {"ui": {"alpine:3": base}}


class TestNightlyReconcile:
    """Root's nightly brings a registry plugin's ledger to plugins.yml's pin."""

    @pytest.fixture
    def stale(self, paths, dashboard, fake_containers, monkeypatch):
        """Grandfathering approved release 1; the platform then moved the
        plugin to release 3 before the lifecycle recorded its releases."""
        import boxmunge.commands.container_update_cmd as cmd
        import boxmunge.supply_chain.plugin_release as pr
        ref = f"{REPO}@{digest(3)}"
        dashboard.store[ref] = image_id(3)
        _plugin(paths, "dashboard", ref)
        fake_containers.remove("dashboard")
        fake_containers.run("dashboard", "ui", image_id(3))
        monkeypatch.setattr(cmd, "plugin_releases", lambda p: {"dashboard": {
            "image": ref, "version": "0.13.3", "role": "ui"}})
        logged = {"op": [], "warn": []}
        monkeypatch.setattr(pr, "log_operation", lambda c, m, *a, **k: logged["op"].append((m, k)))
        monkeypatch.setattr(pr, "log_warning", lambda c, m, *a, **k: logged["warn"].append(m))
        return logged

    def test_stale_approval_is_refreshed_and_logged(self, paths, dashboard, stale):
        result = update_project(paths, _target(paths, "dashboard"), dry_run=False)
        assert result["status"] == "no_change", result["reason"]
        assert read_ledger(paths, "dashboard").services["ui"].approved.digest == digest(3)
        [(line, kwargs)] = stale["op"]
        assert "plugin ledger refreshed to its pinned digest" in line
        assert kwargs["detail"] == {"plugin": "dashboard", "old_digest": digest(1),
                                    "new_digest": digest(3)}

    def test_a_container_on_another_digest_still_drifts_after_reconcile(
            self, paths, dashboard, stale, fake_containers, monkeypatch):
        monkeypatch.setattr(cu, "notify", lambda *a, **k: True)
        dashboard.store["rogue:1"] = image_id(4)
        fake_containers.remove("dashboard")
        fake_containers.run("dashboard", "ui", image_id(4))
        result = update_project(paths, _target(paths, "dashboard"), dry_run=False)
        assert read_ledger(paths, "dashboard").services["ui"].approved.digest == digest(3)
        assert result["status"] == "failed"
        assert result["reason"].startswith("digest_drift: ")

    def test_pins_that_disagree_warn_and_leave_the_ledger(self, paths, dashboard, stale):
        _plugin(paths, "dashboard", f"{REPO}@{digest(2)}")
        update_project(paths, _target(paths, "dashboard"), dry_run=False)
        assert read_ledger(paths, "dashboard").services["ui"].approved.digest == digest(1)
        [warning] = stale["warn"]
        assert "plugins.yml pins" in warning and digest(2) in warning
        assert stale["op"] == []

    def test_the_disagreement_warning_comes_once_a_day(self, paths, dashboard, stale):
        _plugin(paths, "dashboard", f"{REPO}@{digest(2)}")
        update_project(paths, _target(paths, "dashboard"), dry_run=False)
        update_project(paths, _target(paths, "dashboard"), dry_run=False)
        assert len(stale["warn"]) == 1

    def test_the_ledger_error_says_bases_are_recorded_again_too(self, paths, dashboard, monkeypatch):
        import boxmunge.supply_chain.plugin_release as pr
        from boxmunge.state import StateError
        monkeypatch.setattr(pr, "update_ledger", lambda *a, **k: (_ for _ in ()).throw(StateError("bad")))
        with pytest.raises(pr.PluginLedgerError, match="recorded bases"):
            pr.record_plugin_release(paths, "dashboard", "ui", f"{REPO}@{digest(3)}")

    def test_a_linked_compose_file_is_refused_with_a_warning(self, paths, dashboard, stale,
                                                            tmp_path):
        compose = paths.project_dir("dashboard") / "compose.yml"
        elsewhere = tmp_path / "elsewhere.yml"
        elsewhere.write_text(compose.read_text())
        compose.unlink()
        compose.symlink_to(elsewhere)
        update_project(paths, _target(paths, "dashboard"), dry_run=False)
        assert read_ledger(paths, "dashboard").services["ui"].approved.digest == digest(1)
        [warning] = stale["warn"]
        assert "unreadable" in warning and stale["op"] == []

    def test_dry_run_reconciles_nothing(self, paths, dashboard, stale):
        update_project(paths, _target(paths, "dashboard"), dry_run=True)
        assert read_ledger(paths, "dashboard").services["ui"].approved.digest == digest(1)
