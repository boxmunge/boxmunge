# SPDX-License-Identifier: Apache-2.0
"""The real upgrade heal shares one gate refresh across all active plugins."""
import os
from types import SimpleNamespace

from boxmunge import platform_services, plugin_backend, plugin_lifecycle, plugin_store
from boxmunge.commands import upgrade_cmd
from boxmunge.platform_services import restart as restart_services
from boxmunge.plugin_store import PluginStore
from tests.userns_helpers import ready_box


def test_upgrade_with_two_plugins_recreates_gate_once_after_heal(paths, monkeypatch, fake_timers):
    ready_box(paths, monkeypatch)
    store = PluginStore(paths, owner=os.getuid())
    entries = {name: {"revision": name, "grant": {"myapp": "observe"},
        "host": f"{name}.example.com", "uid": 62000 + index, "phase": "active",
        "data_limit_bytes": 1024 ** 3, "release": {"image": f"example.com/{name}@sha256:" + "a" * 64,
        "version": "1.0.0", "role": "ui", "publisher": {
            "issuer": "https://issuer.example.com", "subject_regexp": "^publisher$",
            "match_prefix": f"example.com/{name}", "source_repository": None}}}
        for index, name in enumerate(("dashboard", "badge"))}
    store.write(entries)
    paths.audit_log.touch()
    monkeypatch.setattr(plugin_store, "PluginStore", lambda paths: store)
    monkeypatch.setattr(plugin_lifecycle, "PluginStore", lambda paths: store)
    # Only host provisioning and process boundaries are fake. The constructor,
    # installed-registration check, heal loop, activation and refresh are real.
    monkeypatch.setattr(plugin_backend, "os", SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(plugin_backend, "read", lambda paths: {"auth_host": "auth.example.com"})
    events = []
    # The images are on this box; heal checks their records and presence first.
    monkeypatch.setattr(plugin_backend.DockerPluginBackend, "image_present", lambda self, image: True)
    monkeypatch.setattr(plugin_backend.DockerPluginBackend, "provision",
                        lambda self, name, *args: events.append(("provision", name)))
    monkeypatch.setattr(plugin_backend.DockerPluginBackend, "_runtime", lambda self, name: paths.config)
    monkeypatch.setattr(plugin_backend, "gate_runtime", lambda *args: "a" * 64)
    monkeypatch.setattr(plugin_backend, "ingress", lambda *args: None)
    # systemd's ExecStartPost hands each enabled socket to its plugin UID.
    monkeypatch.setattr(plugin_backend, "_socket_owner", lambda path: int(path.rsplit("/", 2)[-2]))
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *args: events.append(("systemctl", *args)))
    monkeypatch.setattr(plugin_backend, "docker", lambda *args: events.append(("docker", *args)))

    def systemctl(*args):
        events.append(("systemctl", *args))
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(platform_services, "_systemctl", systemctl)
    monkeypatch.setattr(platform_services, "docker", lambda *args: events.append(("docker", *args)))
    monkeypatch.setattr(platform_services, "restart", restart_services)
    assert upgrade_cmd._start_timers(paths, 6, 6) == 0
    assert [event for event in events if event[0] == "provision"] == [
        ("provision", "badge"), ("provision", "dashboard")]
    plugin_starts = [index for index, event in enumerate(events)
                     if event[:2] == ("docker", "compose") and "--pull" in event]
    assert len(plugin_starts) == 2
    gate_starts = [(index, event) for index, event in enumerate(events)
                   if event[:4] == ("docker", "compose", "-p", "boxmunge-gate")]
    assert len(gate_starts) == 1
    index, gate_start = gate_starts[0]
    assert index > max(plugin_starts)
    assert "--build" in gate_start and "--force-recreate" in gate_start
    assert ("systemctl", "enable", "--now", "boxmunge-gate.service") not in events
    assert fake_timers.events == ["timers restarted"]
