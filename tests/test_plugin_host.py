# SPDX-License-Identifier: Apache-2.0
import os
import stat

import yaml

from boxmunge import plugin_backend, plugin_host
from boxmunge.platform_services import restart as restart_services


def test_caddy_attachments_preserve_original_secrets_and_permissions(paths, monkeypatch):
    paths.caddy.mkdir(parents=True, exist_ok=True)
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    path = paths.caddy / "compose.yml"
    original = {"services": {"caddy": {"environment": {"TOKEN": "synthetic-secret"}, "networks": ["boxmunge-proxy"]}},
                "networks": {"boxmunge-proxy": {"external": True}}}
    path.write_text(yaml.safe_dump(original))
    path.chmod(0o640)
    before = path.stat()
    reader = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda p: reader(p, owner=os.getuid()))
    monkeypatch.setattr(plugin_host.ui_sites, "publish", lambda *a: None)
    monkeypatch.setattr(plugin_host, "docker", lambda *args: b"{}")
    plugin_host.ingress(paths, "auth.example.com", {"dashboard": {"phase": "active", "host": "ui.example.com"}}, "a" * 64)
    after = path.stat()
    assert stat.S_IMODE(after.st_mode) == 0o640 and after.st_uid == before.st_uid and after.st_gid == before.st_gid
    doc = yaml.safe_load(path.read_text())
    assert doc["services"]["caddy"]["environment"] == original["services"]["caddy"]["environment"]
    assert doc["networks"]["boxmunge-proxy"] == original["networks"]["boxmunge-proxy"]
    assert doc["networks"]["boxmunge-plugin-dashboard-ingress"]["external"]


def test_one_gate_recreation_per_heal_and_uid_mapped_socket_units(paths, monkeypatch):
    backend = object.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host, backend.offset, backend._gate_ready = paths, "auth.example.com", 165536, False
    backend._runtime = lambda _: paths.config
    calls = []
    monkeypatch.setattr(plugin_backend, "gate_runtime", lambda *args: "a" * 64)
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *args: calls.append(("systemctl", *args)))
    monkeypatch.setattr(plugin_backend, "docker", lambda *args: calls.append(("docker", *args)))
    monkeypatch.setattr(plugin_backend.gate_start, "recreate", lambda paths: calls.append(("gate recreated",)))
    monkeypatch.setattr(plugin_backend.gate_health, "wait_running", lambda paths: calls.append(("gate running",)))
    monkeypatch.setattr(plugin_backend, "ingress", lambda *args: None)
    # systemd's ExecStartPost hands each enabled socket to its plugin UID.
    monkeypatch.setattr(plugin_backend, "_socket_owner", lambda path: int(path.rsplit("/", 2)[-2]))
    entries = {"dashboard": {"phase": "active", "uid": 62000}, "badge": {"phase": "active", "uid": 62001}}
    for name, entry in entries.items():
        backend.activate(name, entry, entries)
    gate_recreations = [call for call in calls if call == ("gate recreated",)]
    assert len(gate_recreations) == 1
    # What an earlier attempt left is cleared before the unit starts; then checked once.
    at = calls.index(gate_recreations[0])
    assert calls[at + 1:at + 3] == [("systemctl", "enable", "--now", "boxmunge-gate.service"), ("gate running",)]
    assert calls.count(("gate running",)) == 1
    assert ("systemctl", "enable", "--now", "boxmunge-apid-worker.socket") in calls
    assert ("systemctl", "enable", "--now", "boxmunge-apid@227536.socket") in calls
    assert ("systemctl", "enable", "--now", "boxmunge-apid@227537.socket") in calls


def test_upgrade_heal_defers_gate_build_until_platform_service_refresh(paths, monkeypatch):
    from types import SimpleNamespace
    from boxmunge import platform_services

    backend = object.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host, backend.offset, backend._gate_ready = paths, "auth.example.com", 165536, False
    backend.defer_gate_restart = True
    backend._runtime = lambda _: paths.config
    calls = []
    monkeypatch.setattr(plugin_backend, "gate_runtime", lambda *args: "a" * 64)
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *args: calls.append(("systemctl", *args)))
    monkeypatch.setattr(plugin_backend, "docker", lambda *args: calls.append(("docker", *args)))
    monkeypatch.setattr(plugin_backend.gate_start, "recreate", lambda paths: calls.append(("gate recreated",)))
    monkeypatch.setattr(plugin_backend, "ingress", lambda *args: None)
    # systemd's ExecStartPost hands each enabled socket to its plugin UID.
    monkeypatch.setattr(plugin_backend, "_socket_owner", lambda path: int(path.rsplit("/", 2)[-2]))
    monkeypatch.setattr(platform_services, "_systemctl", lambda *a: SimpleNamespace(returncode=0, stdout=""))
    entries = {"dashboard": {"phase": "active", "uid": 62000}, "badge": {"phase": "active", "uid": 62001}}
    for name, entry in entries.items():
        backend.activate(name, entry, entries)
    assert ("gate recreated",) not in calls
    assert ("systemctl", "enable", "--now", "boxmunge-gate.service") not in calls
    restart_services(paths)
    assert calls.count(("gate recreated",)) == 1


def _bundle_compose(paths, monkeypatch):
    """caddy/compose.yml as install.sh copies it from the bundle: no ingress networks."""
    paths.caddy.mkdir(parents=True, exist_ok=True)
    path = paths.caddy / "compose.yml"
    path.write_text(yaml.safe_dump({"services": {"caddy": {"networks": ["boxmunge-proxy"]}},
                                    "networks": {"boxmunge-proxy": {"external": True}}}))
    path.chmod(0o640)
    reader = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda p: reader(p, owner=os.getuid()))
    return path


def test_restore_puts_the_gate_and_plugin_networks_back_after_install_replaces_the_file(paths, monkeypatch):
    from boxmunge import plugin_store
    path = _bundle_compose(paths, monkeypatch)
    (paths.config).mkdir(parents=True, exist_ok=True)
    (paths.config / "ui.json").write_text("{}")

    class Grant:
        def __init__(self, phase):
            self.phase = phase
    monkeypatch.setattr(plugin_store, "installed",
                        lambda p: {"dash": Grant("active"), "gone": Grant("failed")})
    plugin_host.restore_ingress_networks(paths)
    doc = yaml.safe_load(path.read_text())
    assert set(doc["services"]["caddy"]["networks"]) == {
        "boxmunge-proxy", "boxmunge-gate-ingress", "boxmunge-plugin-dash-ingress"}
    assert doc["networks"]["boxmunge-gate-ingress"] == {"external": True, "name": "boxmunge-gate-ingress"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_restore_leaves_a_box_without_the_ui_alone(paths, monkeypatch):
    path = _bundle_compose(paths, monkeypatch)
    before = path.read_text()
    plugin_host.restore_ingress_networks(paths)
    assert path.read_text() == before
