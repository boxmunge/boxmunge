# SPDX-License-Identifier: Apache-2.0
"""A failed install stops the plugin's container and socket and drops its UI route."""
import pytest

from boxmunge import plugin_backend
from tests.test_plugin_retry_preflight import ENTRY


@pytest.mark.parametrize("routed", [True, False])
def test_withdraw_stops_and_unroutes_a_failed_plugin(paths, monkeypatch, routed):
    calls = []
    monkeypatch.setattr(plugin_backend, "docker", lambda *a: calls.append(("docker", *a[:2])))
    monkeypatch.setattr(plugin_backend, "systemctl", lambda *a: calls.append(("systemctl", *a)))
    monkeypatch.setattr(plugin_backend, "gate_runtime", lambda p, auth, entries, offset: calls.append(
        ("gate", sorted(n for n, e in entries.items() if e["phase"] in ("installing", "active")))) or "t")
    monkeypatch.setattr(plugin_backend, "ingress", lambda p, auth, entries, token: calls.append(
        ("ingress", sorted(n for n, e in entries.items() if e["phase"] in ("installing", "active")))))
    runtime = paths.config / "plugin-runtime" / "dashboard"
    runtime.mkdir(parents=True)
    (runtime / "compose.yml").write_text("services: {}\n")
    if routed:
        paths.caddy_sites.mkdir(parents=True, exist_ok=True)
        (paths.caddy_sites / "boxmunge-ui.conf").write_text("# routes\n")
    backend = plugin_backend.DockerPluginBackend.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host, backend.offset = paths, "auth.example.com", 1048576
    entries = {"dashboard": ENTRY, "other": {**ENTRY, "phase": "active", "uid": 62001, "host": "o.example.com"}}
    backend.withdraw("dashboard", ENTRY, entries)
    expected = [("docker", "compose", "-p"), ("systemctl", "disable", "--now", "boxmunge-apid@1110576.socket"),
                ("systemctl", "stop", "boxmunge-apid@1110576.service")]
    if routed:
        expected += [("gate", ["other"]), ("ingress", ["other"])]
    assert calls == expected
