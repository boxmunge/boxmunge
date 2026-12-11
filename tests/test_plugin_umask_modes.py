# SPDX-License-Identifier: Apache-2.0
"""Plugin, UI, gate and app-key directories get their exact modes under a
CIS-hardened 077 operator umask (F21: gate/runtime left 0700, so the mapped
gate could not read gate.json and crash-looped)."""
import os
import stat

import pytest

from boxmunge import plugin_backend, plugin_host
from boxmunge import plugin_ownership as ownership
from boxmunge.app_keys import AppKeys
from boxmunge.plugin_backend import DockerPluginBackend
from tests.userns_helpers import S, ready_box


@pytest.fixture
def strict_umask():
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.mark.parametrize("wanted", [0o755, 0o711])
def test_private_directory_is_exact_under_strict_umask(tmp_path, strict_umask, wanted):
    path = tmp_path / "made"
    plugin_host.private_directory(path, owner=os.getuid(), mode=wanted)
    assert mode(path) == wanted and os.lstat(path).st_uid == os.getuid()


def test_private_directory_repairs_its_own_narrowed_directory(tmp_path):
    # A box that ran 0.13.0 under umask 077 already has gate/runtime 0700.
    path = tmp_path / "runtime"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    plugin_host.private_directory(path, owner=os.getuid(), mode=0o755)
    assert mode(path) == 0o755


def test_private_directory_refuses_one_others_can_write(tmp_path):
    path = tmp_path / "runtime"
    path.mkdir()
    os.chmod(path, 0o777)
    with pytest.raises(ValueError, match=r"mode 0777.*not writable by others"):
        plugin_host.private_directory(path, owner=os.getuid(), mode=0o755)


def test_exact_mode_names_path_and_modes_when_the_filesystem_disagrees(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(plugin_host.os, "fchmod", lambda fd, mode: None)
        os.chmod(tmp_path, 0o700)
        with pytest.raises(ValueError, match=rf"{tmp_path} has mode 0700 .* set to mode 0755"):
            plugin_host.exact_mode(fd, tmp_path, 0o755)
    finally:
        os.close(fd)


def test_gate_runtime_is_readable_by_the_mapped_gate_under_strict_umask(paths, monkeypatch, strict_umask):
    (paths.root / "gate").mkdir(exist_ok=True)
    private = plugin_host.private_directory
    monkeypatch.setattr(plugin_host, "private_directory", lambda p, **kw: private(p, **{**kw, "owner": os.getuid()}))
    monkeypatch.setattr(plugin_host, "key_bytes", lambda path, private: b"k" * 32)
    writer = plugin_host.atomic_write_bytes
    # A test cannot hand files to the gate's mapped UID; modes stay real.
    monkeypatch.setattr(plugin_host, "atomic_write_bytes",
                        lambda path, body, *, mode, owner, refuse_link: writer(path, body, mode=mode, refuse_link=refuse_link))
    plugin_host.gate_runtime(paths, "auth.example.com", {}, 0)
    runtime = paths.root / "gate" / "runtime"
    assert mode(runtime) == 0o755
    assert {name: mode(runtime / name) for name in ("gate.json", "proof.key", "proxy.token")} == \
        dict.fromkeys(("gate.json", "proof.key", "proxy.token"), 0o400)
    assert mode(paths.config / "ui-proxy.key") == 0o600


def test_plugin_runtime_and_project_directories_under_strict_umask(paths, monkeypatch, strict_umask):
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

    def missing(*a):
        raise KeyError("unused numeric identity")
    monkeypatch.setattr(plugin_backend.pwd, "getpwuid", missing)
    monkeypatch.setattr(plugin_backend.grp, "getgrgid", missing)
    backend.provision("dashboard", {"uid": 62000, "host": "ui.example.com", "revision": "r1",
                      "release": {"image": "registry.example.com/plugin@sha256:" + "a" * 64}},
                      {"plugin": {"name": "dashboard"}})
    assert mode(paths.config / "plugin-runtime") == 0o700
    assert mode(paths.config / "plugin-runtime" / "dashboard") == 0o700
    assert mode(paths.projects / ".boxmunge-plugin-provision") == 0o711
    assert mode(paths.project_dir("dashboard")) == 0o755
    assert mode(paths.project_dir("dashboard") / "compose.yml") == 0o644


def test_app_key_directories_under_strict_umask(paths, monkeypatch, strict_umask):
    offset = ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "run/apps")
    real_runtime = keys._runtime
    # The app's own leaf is handed to its UID; a test can hand it only to itself.
    monkeypatch.setattr(keys, "_runtime", lambda project, uid, gid: real_runtime(project, os.getuid(), os.getgid()))
    keys.provision("myapp", 1000, 1000, offset)
    assert mode(paths.config / "app-keys") == 0o700
    assert mode(paths.state / "app-public-keys") == 0o755
    assert mode(keys.public_dir("myapp")) == 0o755
    assert mode(keys.public_dir("myapp") / "keys.json") == 0o644
    assert mode(paths.root / "run") == 0o755 and mode(paths.root / "run/apps") == 0o755
    assert mode(paths.root / "run/apps/myapp") == 0o700


def test_plugin_and_ui_commands_run_under_umask_022(strict_umask, monkeypatch):
    from boxmunge.commands import plugin_cmd, ui_cmd
    seen = []

    def record(args, paths):
        current = os.umask(0o077)
        os.umask(current)
        seen.append(current)
    for module, entry in ((plugin_cmd, plugin_cmd.cmd_plugin), (ui_cmd, ui_cmd.cmd_ui)):
        monkeypatch.setattr(module, "run", record)
        os.umask(0o077)
        entry(["list"])
    assert seen == [0o022, 0o022]
