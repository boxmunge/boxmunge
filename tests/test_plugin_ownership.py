# SPDX-License-Identifier: Apache-2.0
"""Project ownership is recorded only for directories created by provision."""
import errno
import os
from pathlib import Path

import pytest
import yaml

from boxmunge import plugin_backend, plugin_ownership as ownership
from boxmunge.plugin_backend import DockerPluginBackend
from boxmunge.project_registry import add_project, load_registered_projects
from tests.userns_helpers import S, ready_box


@pytest.fixture
def backend(paths, monkeypatch):
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(ownership, "OWNER", os.getuid())
    private = plugin_backend.private_directory
    monkeypatch.setattr(plugin_backend, "private_directory", lambda p, **kw: private(p, owner=os.getuid(), **kw))
    writer = plugin_backend.write
    monkeypatch.setattr(plugin_backend, "write", lambda p, body, **kw: writer(p, body, uid=os.getuid(), **kw))
    monkeypatch.setattr(ownership, "write", lambda p, body, **kw: writer(p, body, uid=os.getuid()))
    backend = object.__new__(DockerPluginBackend)
    backend.paths, backend.offset, backend.auth_host = paths, S, "auth.example.com"
    backend._gate_user = lambda: None
    backend._refresh_gate = lambda entries: "a" * 64
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *a: None)
    monkeypatch.setattr(plugin_backend, "ingress", lambda *a: None)
    def missing(*a):
        raise KeyError("unused numeric identity")
    monkeypatch.setattr(plugin_backend.pwd, "getpwuid", missing)
    monkeypatch.setattr(plugin_backend.grp, "getgrgid", missing)
    return backend


def entry():
    return {"uid": 62000, "host": "ui.example.com", "revision": "r1",
            "release": {"image": "registry.example.com/plugin@sha256:" + "a" * 64}}


def test_provision_preserves_starter_schema_and_contract(backend, paths):
    from boxmunge.plugin_manifest import release_manifest
    path = Path(__file__).resolve().parents[1] / "plugins/dashboard-starter/manifest.yml"
    manifest = yaml.safe_load(path.read_text())
    backend.provision("dashboard", entry(), manifest)
    published = yaml.safe_load(paths.project_manifest("dashboard").read_text())
    assert published["schema_version"] == manifest["schema_version"] == 4
    assert release_manifest(published)["name"] == "dashboard"


def test_provision_records_identity_and_rejects_a_replacement_directory(backend, paths):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    ownership.require(paths, "dashboard")
    old = paths.project_dir("dashboard")
    old.rename(paths.projects / "original")
    old.mkdir()
    sentinel = old / "manifest.yml"
    sentinel.write_text("ordinary project")
    with pytest.raises(ValueError, match="not the one created"):
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert sentinel.read_text() == "ordinary project"


def test_record_ledger_moves_the_approval_to_each_release(backend, paths):
    """container-update judges a plugin by its ledger: each (re)install at a
    new pinned digest approves that digest."""
    from boxmunge.supply_chain.ledger import read_ledger
    backend.record_ledger("dashboard", entry())
    approved = read_ledger(paths, "dashboard").services["ui"].approved
    assert (approved.digest, approved.how) == ("sha256:" + "a" * 64, "compose")
    moved = entry()
    moved["release"]["image"] = "registry.example.com/plugin@sha256:" + "b" * 64
    backend.record_ledger("dashboard", moved)
    approved = read_ledger(paths, "dashboard").services["ui"].approved
    assert (approved.digest, approved.how) == ("sha256:" + "b" * 64, "compose")


def test_provision_refuses_an_unpinned_image_before_writing_anything(backend, paths):
    bad = entry()
    bad["release"]["image"] = "registry.example.com/plugin:1.2.3"
    with pytest.raises(ValueError, match="not pinned by digest"):
        backend.provision("dashboard", bad, {"plugin": {"name": "dashboard"}})
    assert not paths.project_dir("dashboard").exists()
    assert not ownership.runtime(paths, "dashboard").exists()


def test_runtime_directory_alone_does_not_claim_an_ordinary_project(backend, paths):
    add_project("dashboard", paths)
    paths.project_dir("dashboard").mkdir()
    backend._runtime("dashboard")
    with pytest.raises(ValueError, match="no plugin ownership"):
        backend.check_provision("dashboard", entry(), {})
    assert not ownership.marker(paths, "dashboard").exists()


def test_failed_install_removal_does_not_create_runtime_or_touch_project(backend, paths, monkeypatch):
    add_project("dashboard", paths)
    paths.project_dir("dashboard").mkdir()
    sentinel = paths.project_dir("dashboard") / "manifest.yml"
    sentinel.write_text("ordinary project")
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: pytest.fail("unowned project reached Docker"))
    with pytest.raises(ValueError, match="container may still be running"):
        backend.remove("dashboard", entry(), {})
    assert sentinel.read_text() == "ordinary project"
    assert not ownership.runtime(paths, "dashboard").exists()
    assert "dashboard" in load_registered_projects(paths)


def test_removal_unlinks_marker_and_preserves_project_on_another_filesystem(backend, paths, monkeypatch):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: None)
    def cross_device(*args):
        raise OSError(errno.EXDEV, "another filesystem")
    monkeypatch.setattr(plugin_backend, "durable_rename_dir", cross_device)
    backend.remove("dashboard", entry(), {})
    assert paths.project_dir("dashboard").exists()
    assert not ownership.marker(paths, "dashboard").exists()
    assert "dashboard" not in load_registered_projects(paths)


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "fifo", "mode", "owner"])
def test_ownership_record_requires_a_private_plain_file(backend, paths, tmp_path, monkeypatch, kind):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    file = ownership.marker(paths, "dashboard")
    if kind == "mode":
        file.chmod(0o644)
    elif kind == "owner":
        monkeypatch.setattr(ownership, "OWNER", os.getuid() + 1)
    elif kind == "hardlink":
        os.link(file, tmp_path / "other")
    else:
        file.unlink()
        if kind == "fifo":
            os.mkfifo(file)
        else:
            file.symlink_to(tmp_path / "absent")
    with pytest.raises((OSError, ValueError)):
        ownership.require(paths, "dashboard")


def test_ordinary_project_registration_refuses_a_plugin_reserved_name(backend, paths):
    backend._runtime("dashboard")
    with pytest.raises(ValueError, match="reserved for a plugin"):
        add_project("dashboard", paths)


def test_project_publication_refuses_a_name_that_appeared_during_provision(backend, paths, monkeypatch):
    real = plugin_backend.rename_noreplace
    sentinel = paths.project_dir("dashboard") / "manifest.yml"
    def competing_project(src_fd, source, target, **kwargs):
        sentinel.parent.mkdir()
        sentinel.write_text("ordinary project")
        real(src_fd, source, target, **kwargs)
    monkeypatch.setattr(plugin_backend, "rename_noreplace", competing_project)
    with pytest.raises(FileExistsError):
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert sentinel.read_text() == "ordinary project"
    assert not ownership.marker(paths, "dashboard").exists()
    assert not list((paths.projects / ".boxmunge-plugin-provision").iterdir())


def test_removal_revokes_plugin_wiring_without_taking_a_replacement_project(backend, paths, monkeypatch):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    original = paths.project_dir("dashboard")
    original.rename(paths.projects / "original")
    original.mkdir()
    sentinel = original / "manifest.yml"
    sentinel.write_text("ordinary project")
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: pytest.fail("replacement reached Docker teardown"))
    with pytest.raises(ValueError, match="container may still be running"):
        backend.remove("dashboard", entry(), {})
    assert sentinel.read_text() == "ordinary project"


def test_private_publication_area_is_never_a_project_entry(backend, paths):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert sorted(p.name for p in paths.project_entries()) == ["dashboard"]


def test_check_provision_does_not_create_identities_or_directories(backend, paths):
    backend._gate_user = lambda: pytest.fail("check created the gate identity")
    backend.check_provision("dashboard", entry(), {})
    assert not ownership.runtime(paths, "dashboard").exists()
    assert not (paths.projects / ".boxmunge-plugin-provision").exists()
    assert not paths.project_dir("dashboard").exists()


def test_missing_runtime_compose_refuses_to_claim_container_stopped(backend, paths, monkeypatch):
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    (ownership.runtime(paths, "dashboard") / "compose.yml").unlink()
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: pytest.fail("missing runtime reached Docker"))
    with pytest.raises(ValueError, match="runtime Compose file is missing"):
        backend.remove("dashboard", entry(), {})
    assert ownership.marker(paths, "dashboard").exists()
    assert "dashboard" in load_registered_projects(paths)


def test_plugin_registration_cannot_adopt_an_ordinary_registration(paths):
    add_project("dashboard", paths)
    before = (paths.state / "projects.txt").read_bytes()
    with pytest.raises(ValueError, match="belongs to a registered project"):
        add_project("dashboard", paths, plugin=True)
    assert (paths.state / "projects.txt").read_bytes() == before


def test_provision_rechecks_a_project_added_after_its_initial_check(backend, paths):
    sentinel = paths.project_dir("dashboard") / "manifest.yml"
    def ordinary_project_wins():
        add_project("dashboard", paths)
        sentinel.parent.mkdir()
        sentinel.write_text("ordinary project, not a plugin")
    backend._gate_user = ordinary_project_wins
    with pytest.raises(ValueError, match="no plugin ownership"):
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert sentinel.read_text() == "ordinary project, not a plugin"
    assert load_registered_projects(paths) == {"dashboard"}
    assert not ownership.marker(paths, "dashboard").exists()
    assert not (ownership.runtime(paths, "dashboard") / "compose.yml").exists()
    # Repeating the failed install cannot reinterpret this project as owned.
    with pytest.raises(ValueError, match="no plugin ownership"):
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert sentinel.read_text() == "ordinary project, not a plugin"


def test_waiting_project_add_rechecks_plugin_publication_under_registry_lock(backend, paths, monkeypatch):
    from contextlib import contextmanager
    from boxmunge import project_registry
    original_lock = project_registry.registry_lock
    @contextmanager
    def plugin_wins_before_project_add_takes_the_lock(paths):
        # project-add already passed its outside check, but hasn't locked yet.
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
        with original_lock(paths):
            yield
    monkeypatch.setattr(project_registry, "registry_lock", plugin_wins_before_project_add_takes_the_lock)
    with pytest.raises(ValueError, match="reserved for a plugin"):
        add_project("dashboard", paths)
    ownership.require(paths, "dashboard")
    assert load_registered_projects(paths) == {"dashboard"}
    assert "plugin:" in paths.project_manifest("dashboard").read_text()


def test_provision_holds_registry_lock_until_files_and_registration_are_published(backend, paths, monkeypatch):
    import fcntl
    from boxmunge.lock_file import LockFile
    real = plugin_backend.rename_noreplace
    def publish_while_locked(*args, **kwargs):
        with LockFile(paths.state / ".registry.lock") as other:
            assert not other.acquire(fcntl.LOCK_EX | fcntl.LOCK_NB)
        real(*args, **kwargs)
    monkeypatch.setattr(plugin_backend, "rename_noreplace", publish_while_locked)
    backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert load_registered_projects(paths) == {"dashboard"}
    ownership.require(paths, "dashboard")


def test_owned_plugin_can_be_reprovisioned_and_healed(backend, paths):
    manifest = {"plugin": {"name": "dashboard"}}
    backend.provision("dashboard", entry(), manifest)
    record = ownership.record(paths, "dashboard")
    (ownership.runtime(paths, "dashboard") / "compose.yml").unlink()
    paths.project_manifest("dashboard").unlink()
    backend.provision("dashboard", entry(), manifest)
    assert ownership.record(paths, "dashboard") == record
    assert paths.project_manifest("dashboard").is_file()
    assert (ownership.runtime(paths, "dashboard") / "compose.yml").is_file()
    assert load_registered_projects(paths) == {"dashboard"}


def test_provision_rechecks_registration_before_creating_ownership(backend, paths):
    # An ordinary project may be registered before its first release exists.
    backend._gate_user = lambda: add_project("dashboard", paths)
    with pytest.raises(ValueError, match="belongs to a registered project"):
        backend.provision("dashboard", entry(), {"plugin": {"name": "dashboard"}})
    assert load_registered_projects(paths) == {"dashboard"}
    assert not paths.project_dir("dashboard").exists()
    assert not ownership.marker(paths, "dashboard").exists()
    assert not (ownership.runtime(paths, "dashboard") / "compose.yml").exists()


def _volume_entry():
    return {**entry(), "data_limit_bytes": 256 * 1024**2, "release": {
        "publisher": {"issuer": "https://issuer.example", "subject": "publisher"}}}


def _fake_volumes(monkeypatch, labels):
    from boxmunge import plugin_storage as storage
    import json
    name = storage.name("dashboard")
    volumes, calls = {name: {"Name": name, "Driver": "local", "Options": {}, "Labels": labels}}, []
    def docker(*args):
        calls.append(args)
        if args[:2] == ("volume", "ls"):
            return "\n".join(volumes)
        if args[:2] == ("volume", "inspect"):
            return json.dumps([volumes[args[-1]]])
        assert args[:2] == ("volume", "rm")
        del volumes[args[-1]]
        return ""
    monkeypatch.setattr(storage, "_docker", docker)
    return volumes


def test_removal_without_project_directory_or_record_purges_a_foreign_volume(backend, paths, monkeypatch):
    # An install that failed at the volume-identity check never created the
    # project directory or its record; remove --purge must still finish.
    volumes = _fake_volumes(monkeypatch, {"other": "volume"})
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: pytest.fail("no Compose file, nothing to bring down"))
    monkeypatch.setattr("boxmunge.docker_containers.project_containers", lambda name: [])
    ownership.runtime(paths, "dashboard").mkdir(parents=True)
    assert not paths.project_dir("dashboard").exists() and not ownership.marker(paths, "dashboard").exists()
    backend.remove("dashboard", _volume_entry(), {}, purge=True)
    assert not volumes
    assert not ownership.marker(paths, "dashboard").exists()


def test_removal_without_purge_still_refuses_a_foreign_volume_and_names_the_route(backend, paths, monkeypatch):
    volumes = _fake_volumes(monkeypatch, {"other": "volume"})
    from boxmunge import plugin_storage as storage
    with pytest.raises(storage.VolumeIdentityError, match="plugin remove dashboard --purge"):
        storage.purge("dashboard", _volume_entry())
    assert volumes


def test_purge_says_which_mismatched_volume_it_removes(backend, paths, monkeypatch, capsys):
    _fake_volumes(monkeypatch, {})
    backend.remove("dashboard", _volume_entry(), {}, purge=True)
    out = capsys.readouterr().out
    assert "boxmunge-plugin-dashboard-data" in out and "did not match" in out


def test_removal_without_record_still_refused_when_the_project_directory_exists(backend, paths, monkeypatch):
    add_project("dashboard", paths)
    paths.project_dir("dashboard").mkdir()
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: pytest.fail("unowned project reached Docker"))
    with pytest.raises(ValueError, match="ownership record is missing"):
        backend.remove("dashboard", entry(), {})


def test_removal_without_compose_file_refuses_while_its_containers_run(backend, paths, monkeypatch):
    from types import SimpleNamespace
    _fake_volumes(monkeypatch, {})
    ownership.runtime(paths, "dashboard").mkdir(parents=True)
    monkeypatch.setattr("boxmunge.docker_containers.project_containers",
                        lambda name: [SimpleNamespace(name="dashboard-ui-1", running=True),
                                      SimpleNamespace(name="dashboard-old-1", running=False)])
    with pytest.raises(ValueError, match=r"containers are running: dashboard-ui-1\. As root, stop them"):
        backend.remove("dashboard", _volume_entry(), {}, purge=True)


def _runtime_with_leftovers(paths, outside):
    run = ownership.runtime(paths, "dashboard")
    (run / "retired-project-r0").mkdir(parents=True)
    (run / "retired-project-r0" / "manifest.yml").write_text("x")
    (run / "compose.yml").write_text("services: {}")
    (run / "retired-project-r0" / "escape").symlink_to(outside)
    return run


def test_purge_deletes_runtime_folder_and_never_follows_a_planted_link(backend, paths, monkeypatch, tmp_path):
    _fake_volumes(monkeypatch, {})
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: None)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    run = _runtime_with_leftovers(paths, outside)
    backend.remove("dashboard", _volume_entry(), {}, purge=True)
    assert not run.exists()
    assert (outside / "keep.txt").read_text() == "keep"


def test_plain_remove_keeps_the_runtime_folder(backend, paths, monkeypatch, tmp_path):
    _fake_volumes(monkeypatch, {})
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: None)
    run = _runtime_with_leftovers(paths, tmp_path)
    backend.remove("dashboard", _volume_entry(), {})
    assert (run / "retired-project-r0").is_dir() and (run / "compose.yml").exists()


def test_purge_refuses_a_runtime_dir_that_is_a_link(backend, paths, tmp_path):
    from boxmunge import plugin_removal
    outside = tmp_path / "real"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    run = ownership.runtime(paths, "dashboard")
    run.parent.mkdir(parents=True, exist_ok=True)
    run.symlink_to(outside)
    with pytest.raises(ValueError, match="not a root-owned directory"):
        plugin_removal.purge_runtime(paths, "dashboard")
    assert (outside / "keep.txt").exists()
