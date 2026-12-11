# SPDX-License-Identifier: Apache-2.0
"""Heal verifies the plugin API socket's owner after fixing it, and never
reports success while the socket is still root-owned."""
import os

import pytest

from boxmunge import plugin_backend
from boxmunge.plugin_backend import DockerPluginBackend
from tests.test_plugin_lifecycle import Backend, install, manager  # noqa: F401 (fixture)

UID = 1110576


class Sockets:
    """Owner of the socket as systemd leaves it: root until the socket unit
    (re)starts, when ExecStartPost chowns it, unless `chown_works` is false."""
    def __init__(self, monkeypatch, owner, chown_works=True):
        self.owner, self.chown_works, self.calls = owner, chown_works, []
        monkeypatch.setattr(plugin_backend, "systemctl", self.systemctl)
        monkeypatch.setattr(plugin_backend, "_socket_owner", lambda path: self.owner)

    def systemctl(self, *args):
        self.calls.append(args)
        if args[:1] == ("restart",) and self.chown_works:
            self.owner = UID


def _backend(paths):
    backend = DockerPluginBackend.__new__(DockerPluginBackend)
    backend.paths, backend.offset = paths, 1048576
    return backend


def test_a_root_owned_socket_is_restarted_and_verified(paths, monkeypatch):
    sockets = Sockets(monkeypatch, owner=0)
    _backend(paths)._settle_api_socket(UID)
    assert sockets.calls == [("stop", f"boxmunge-apid@{UID}.service"), ("restart", f"boxmunge-apid@{UID}.socket")]
    assert sockets.owner == UID


def test_a_correct_socket_is_left_alone(paths, monkeypatch):
    sockets = Sockets(monkeypatch, owner=UID)
    _backend(paths)._settle_api_socket(UID)
    assert sockets.calls == []


def test_a_socket_still_wrong_after_restart_is_an_error_naming_path_owner_and_remedy(paths, monkeypatch):
    Sockets(monkeypatch, owner=0, chown_works=False)
    with pytest.raises(ValueError) as caught:
        _backend(paths)._settle_api_socket(UID)
    text = str(caught.value)
    assert f"/run/boxmunge/plugins/{UID}/api.sock" in text and "UID 0" in text
    assert f"journalctl -u boxmunge-apid@{UID}.socket" in text


def test_a_socket_missing_after_restart_is_an_error(paths, monkeypatch):
    # enable --now and the restart both succeeded, so systemd must have made
    # the socket; its absence is a broken unit, never a healed plugin.
    Sockets(monkeypatch, owner=None, chown_works=False)
    with pytest.raises(ValueError, match=r"owned by nobody \(missing\)"):
        _backend(paths)._settle_api_socket(UID)


class SocketBackend(Backend):
    def activate(self, name, entry, entries):
        super().activate(name, entry, entries)
        _backend(None)._settle_api_socket(UID)


def test_heal_reports_a_problem_not_success_for_a_wrong_owner(manager, monkeypatch):  # noqa: F811
    install(manager)
    Sockets(monkeypatch, owner=0, chown_works=False)
    manager.backend.__class__ = SocketBackend
    problems = manager.heal()
    assert len(problems) == 1 and "could not be healed" in problems[0] and "UID 0" in problems[0]


def test_heal_of_a_root_owned_socket_succeeds_after_the_restart(manager, monkeypatch):  # noqa: F811
    install(manager)
    sockets = Sockets(monkeypatch, owner=0)
    manager.backend.__class__ = SocketBackend
    assert manager.heal() == []
    assert sockets.owner == UID


def test_the_owner_is_read_without_following_links(tmp_path):
    target = tmp_path / "real"
    target.touch()
    (tmp_path / "link").symlink_to(target)
    assert plugin_backend._socket_owner(str(tmp_path / "link")) == os.getuid()
    assert plugin_backend._socket_owner(str(tmp_path / "missing")) is None


def test_activate_settles_the_socket_after_enabling_it(paths, monkeypatch):
    sockets = Sockets(monkeypatch, owner=0)
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: sockets.calls.append(("docker",)))
    monkeypatch.setattr(plugin_backend, "ingress", lambda *a: None)
    backend = _backend(paths)
    backend._runtime = lambda name: paths.config / "plugin-runtime" / name
    backend.auth_host, backend._refresh_gate, backend.refresh = "a.example.com", lambda e: "t", lambda n, e: None
    backend.activate("dashboard", {"uid": UID - 1048576}, {})
    assert sockets.owner == UID
    assert sockets.calls.index(("restart", f"boxmunge-apid@{UID}.socket")) < sockets.calls.index(("docker",))
