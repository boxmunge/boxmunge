# SPDX-License-Identifier: Apache-2.0
import os
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.admin_overlay import mounts
from boxmunge.app_keys import AppKeys
from boxmunge.commands import ui_app_keys as cli
from tests.userns_helpers import ready_box


@pytest.mark.parametrize("installed", [False, True])
def test_explicit_ids_provision_before_first_admin_deployment(paths, monkeypatch, installed):
    ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    manifest = {"schema_version": 3, "project": "myapp", "services": {"admin": {"port": 8000}}}
    if installed:
        paths.project_dir("myapp").mkdir()
        paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "run/apps")
    monkeypatch.setattr(keys, "_runtime", lambda project, uid, gid:
                        keys.socket_dir(project).mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(cli, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(cli, "AppKeys", lambda _: keys)
    monkeypatch.setattr(cli, "systemctl", lambda *args: None)
    monkeypatch.setattr(cli, "load_manifest", lambda *args: pytest.fail("explicit provisioning must not load the installed manifest"))
    monkeypatch.setattr(cli, "read_users", lambda *args: pytest.fail("explicit IDs must not need deployed service users"))

    # No installed admin block exists when the documented first command runs.
    cli.run_app_keys(["provision", "myapp", "--uid", "1000", "--gid", "1000"], paths)
    assert (keys.binding("myapp")["uid"], keys.binding("myapp")["gid"]) == (1000, 1000)
    assert keys.public_dir("myapp").joinpath("keys.json").is_file()
    assert keys.socket_dir("myapp").is_dir()

    # Only now install the admin declaration; its overlay consumes those keys.
    manifest["admin"] = {"service": "admin", "data": {"stats": {"path": "/admin/stats"}}}
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))
    service, binding, volumes = mounts(paths, manifest, keys=keys)
    assert service == "admin" and binding["uid"] == binding["gid"] == 1000
    assert {volume["target"] for volume in volumes} == {"/run/boxmunge-admin", "/run/boxmunge-admin-keys"}


def _signer_id(keys, project):
    import hashlib
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    raw = keys.signer(project).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


def test_deploy_mounts_never_read_the_private_key(paths, monkeypatch):
    # Unprivileged deploy cannot read config/app-keys (root 0700, key 0600).
    from boxmunge import app_keys as module
    offset = ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "run/apps")
    monkeypatch.setattr(keys, "_runtime", lambda project, uid, gid:
                        keys.socket_dir(project).mkdir(parents=True, exist_ok=True))
    manifest = {"schema_version": 3, "project": "shop", "services": {"admin": {"port": 8000}},
                "admin": {"service": "admin", "data": {"stats": {"path": "/admin/stats"}}}}
    for rotate in (False, True):
        keys.provision("shop", 1000, 1000, offset, rotate=rotate)
        expected = _signer_id(keys, "shop")
        real = module.key_bytes

        def denied(path, *, private, owner):
            if private:
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, private=private, owner=owner)

        monkeypatch.setattr(module, "key_bytes", denied)
        service, binding, volumes = mounts(paths, manifest, keys=keys)
        assert service == "admin" and binding["key_id"] == expected
        assert (binding["uid"], binding["gid"]) == (1000, 1000)
        monkeypatch.setattr(module, "key_bytes", real)
    assert keys.binding("shop")["key_id"] == expected
