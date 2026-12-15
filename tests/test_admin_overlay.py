# SPDX-License-Identifier: Apache-2.0
"""Admin socket identity is deferred only until release users are decided."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import admin_overlay, compose
from boxmunge.app_keys import AppKeys
from boxmunge.bind_sources import BindSourceError
from boxmunge.commands import deploy_images, release_config, ui_app_keys
from boxmunge.commands.deploy import run_deploy
from boxmunge.docker_containers import ImageFacts
from boxmunge.project_registry import add_project
from boxmunge.release_target import DeployRefused
from boxmunge.run_as import ServiceUser, read_users, write_users
from boxmunge.supply_chain.release_digests import ReleaseDigests
from tests.bundle_helpers import manifest_text, place_bundle
from tests.txn_helpers import docker_off
from tests.userns_helpers import ready_box

NO_DIGESTS = ReleaseDigests({}, {})
MISMATCH = ("Admin service UID/GID does not match its provisioned socket. Deploy normally sets this up. "
            "For repair, run sudo boxmunge-server ui app-keys provision PROJECT --uid UID --gid GID, then redeploy.")
COMPOSE = {"services": {"web": {"build": "."}}}


def _manifest(user="1000:1001"):
    manifest = yaml.safe_load(manifest_text())
    manifest["schema_version"] = 3
    manifest["services"]["web"]["security"] = {"user": user}
    manifest["admin"] = {"service": "web", "data": {"stats": {"path": "/admin/stats"}}}
    return manifest


@pytest.fixture
def provisioned(paths, monkeypatch):
    ready_box(paths, monkeypatch)
    paths.audit_log.touch(exist_ok=True)
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "run/apps")
    monkeypatch.setattr(keys, "_runtime", lambda project, uid, gid:
                        keys.socket_dir(project).mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(ui_app_keys, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(ui_app_keys, "AppKeys", lambda _: keys)
    monkeypatch.setattr(ui_app_keys, "systemctl", lambda *args: None)
    monkeypatch.setattr(admin_overlay, "AppKeys", lambda _: keys)
    ui_app_keys.run_app_keys(["provision", "myapp", "--uid", "1000", "--gid", "1001"], paths)
    assert read_users(paths, "myapp") == {}
    return keys


@pytest.fixture
def images(monkeypatch):
    def build(target, services, refetch, *, pull, ledger, rerun, render, recorded, paths):
        # Exercise the second unresolved render, with resolved image approvals.
        render(NO_DIGESTS)
        return {}, NO_DIGESTS

    monkeypatch.setattr(deploy_images, "build_and_pull", build)
    monkeypatch.setattr(deploy_images, "image_facts",
                        lambda ref: ImageFacts("sha256:" + "a" * 64, "", ()))


def _install(paths, user="1000:1001"):
    project = paths.project_dir("myapp")
    project.mkdir(parents=True, exist_ok=True)
    (project / "compose.yml").write_text(yaml.safe_dump(COMPOSE))
    return _manifest(user)


@pytest.mark.decides_users
@pytest.mark.parametrize("preexisting", [False, True])
def test_first_admin_deploy_and_redeploy(paths, provisioned, images, monkeypatch, capsys, preexisting):
    waited = []
    monkeypatch.setattr('boxmunge.admin_startup.wait_running',
                        lambda project, service: waited.append((project, service)))
    from boxmunge import docker

    monkeypatch.setattr("boxmunge.bundle.BUNDLE_SCRATCH", paths.root)
    from boxmunge.commands import app_keys_ensure
    from boxmunge import app_keys_client
    if not preexisting:
        provisioned.remove("myapp")
    monkeypatch.setattr(app_keys_ensure, "os", SimpleNamespace(geteuid=lambda: 0, getgid=os.getgid))
    monkeypatch.setattr(app_keys_ensure, "AppKeys", lambda _: provisioned)
    monkeypatch.setattr(app_keys_ensure, "systemctl", lambda *a, **kw: None)
    monkeypatch.setattr(app_keys_client, "ensure", lambda paths, project, ids: app_keys_ensure.ensure(paths, project))
    literal_config = docker.compose_config

    def merged_config(project_dir, compose_files=None, **kwargs):
        # The unit tier's Compose stand-in reads compose.yml alone. Include
        # the generated overlay so the real start guard sees its admin mounts.
        model = json.loads(literal_config(project_dir, compose_files, **kwargs))
        for filename in (compose_files or [])[1:]:
            overlay = yaml.safe_load((Path(project_dir) / filename).read_text())
            for name, service in overlay.get("services", {}).items():
                model["services"][name].update(service)
        return json.dumps(model)

    monkeypatch.setattr(docker, "compose_config", merged_config)
    actual_owner = deploy_images.deploy_checks._owner_uid

    def socket_owner(target, model, mount, offset):
        # Provisioning's runtime stand-in cannot chown to remapped host IDs.
        if mount.source == str(provisioned.socket_dir("myapp")):
            return 1000
        return actual_owner(target, model, mount, offset)

    monkeypatch.setattr(deploy_images.deploy_checks, "_owner_uid", socket_owner)
    add_project("myapp", paths)
    place_bundle(paths, files={"manifest.yml": yaml.safe_dump(_manifest()),
                               "compose.yml": yaml.safe_dump(COMPOSE),
                               "Dockerfile": "FROM scratch\n"})
    with docker_off() as up:
        assert run_deploy("myapp", paths) == 0
        assert up.called
    users = read_users(paths, "myapp")
    assert users["web"].owner_ids() == (1000, 1001)
    overlay = yaml.safe_load(paths.project_compose_override("myapp").read_text())
    assert overlay["services"]["web"]["user"] == "1000:1001"
    assert overlay["services"]["web"]["volumes"][0]["source"] == str(provisioned.socket_dir("myapp"))
    assert "Admin socket UID/GID check deferred: scratch render" in capsys.readouterr().out
    with docker_off() as up:
        assert run_deploy("myapp", paths, redeploy=True) == 0
        assert up.called
    assert read_users(paths, "myapp") == users
    assert waited == [('myapp', 'web'), ('myapp', 'web')]


@pytest.mark.decides_users
@pytest.mark.parametrize("user", ["1002:1001", "1000:1002"])
@pytest.mark.parametrize("recorded", [False, True])
def test_changed_identity_is_decided_before_binding_setup(
        paths, provisioned, images, monkeypatch, user, recorded):
    manifest = _install(paths, user)
    old_users = {"web": ServiceUser("1000:1001", "manifest")} if recorded else {}
    if recorded:
        write_users(paths, "myapp", old_users)
    guards = []
    monkeypatch.setattr(release_config.security_regression_guard, "guard_release",
                        lambda *args: guards.append(True))
    decision = release_config.decide_release_users("myapp", paths, manifest, "deploy", pull=False)
    assert decision.users["web"].owner_ids() == tuple(map(int, user.split(":")))
    assert guards == [True]
    assert provisioned.binding("myapp")["uid"] == 1000
    assert read_users(paths, "myapp") == old_users
    assert not paths.project_compose_override("myapp").exists()


@pytest.mark.parametrize("recorded", [None, "1000:1001", "2000:2001"])
def test_unresolved_scratch_never_uses_recorded_owner(
        paths, provisioned, monkeypatch, tmp_path, capsys, recorded):
    if recorded:
        write_users(paths, "myapp", {"web": ServiceUser(recorded, "manifest")})
    monkeypatch.setattr(compose, "recorded_users",
                        lambda *args: pytest.fail("unresolved scratch must not read users"))
    overlay = tmp_path / "scratch.yml"
    release_config._render_scratch(paths, _manifest(), COMPOSE, overlay,
                                    release_config._UNRESOLVED)
    service = yaml.safe_load(overlay.read_text())["services"]["web"]
    assert "user" not in service
    assert "BOXMUNGE_ADMIN_SOCKET" not in service.get("environment", {})
    assert not service.get("volumes")
    assert "Admin socket UID/GID check deferred: scratch render" in capsys.readouterr().out


@pytest.mark.parametrize("users", [{}, {"web": ServiceUser("2000:2001", "manifest")},
                                   {"web": ServiceUser(None, "manifest")}])
def test_final_render_keeps_owner_check_strict(paths, provisioned, users):
    # Even a matching previous record must not replace an empty decision.
    write_users(paths, "myapp", {"web": ServiceUser("1000:1001", "manifest")})
    with pytest.raises(BindSourceError) as error:
        compose.render_compose_override(paths, _manifest(), COMPOSE, users=users,
                                         installing=True, **NO_DIGESTS.overlay())
    assert str(error.value) == MISMATCH


def test_generated_config_does_not_fall_back_to_recorded_users(paths, provisioned):
    manifest = _install(paths)
    write_users(paths, "myapp", {"web": ServiceUser("1000:1001", "manifest")})
    with pytest.raises(DeployRefused, match="numeric non-root user"):
        release_config.generate_release_config("myapp", paths, manifest, "deploy", {}, NO_DIGESTS)
    assert not paths.project_compose_override("myapp").exists()


@pytest.mark.parametrize("kwargs", [{}, {"installing": True, "users": {}}])
def test_unresolved_mode_requires_installing_without_decided_users(paths, kwargs):
    with pytest.raises(ValueError, match="unresolved users are only allowed"):
        compose.render_compose_override(paths, _manifest(), COMPOSE,
                                         users_unresolved=True, **kwargs)


@pytest.mark.decides_users
def test_guard_reads_final_decided_scratch(paths, provisioned, images, monkeypatch):
    manifest = _install(paths)
    guarded = []

    def guard(paths, target, manifest):
        overlay = yaml.safe_load(Path(target.compose.files[1]).read_text())
        guarded.append(overlay["services"]["web"]["user"])

    monkeypatch.setattr(release_config.security_regression_guard, "guard_release", guard)
    decision = release_config.decide_release_users("myapp", paths, manifest, "deploy", pull=False)
    assert decision.users["web"].owner_ids() == (1000, 1001)
    assert guarded == ["1000:1001"]
