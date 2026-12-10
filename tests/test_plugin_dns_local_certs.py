# SPDX-License-Identifier: Apache-2.0
"""A --self-signed-tls box (local_certs) installs plugins and enables the UI
without public DNS, as its deploys do; any other box is still checked."""
from types import SimpleNamespace

import pytest

from boxmunge import plugin_backend, ui_enable
from boxmunge.state import StateError

LOCAL_CERTS = "{\n    local_certs\n}\n"


def _not_ready(*args, **kwargs):
    return SimpleNamespace(ready=False, box=(), hosts=(), error="no answer", timed_out=None)


def _backend(paths, monkeypatch):
    backend = plugin_backend.DockerPluginBackend.__new__(plugin_backend.DockerPluginBackend)
    backend.paths, backend.auth_host = paths, "auth.example.com"
    monkeypatch.setattr(plugin_backend, "collect", lambda paths: {})
    monkeypatch.setattr(plugin_backend, "unreadable_projects", lambda index: [])
    monkeypatch.setattr(plugin_backend, "lookup", lambda index, host: None)
    return backend


@pytest.mark.parametrize("local", [True, False])
def test_plugin_install_dns_follows_local_certs(paths, monkeypatch, capsys, local):
    paths.caddyfile.parent.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text(LOCAL_CERTS if local else "{\n    email ops@example.com\n}\n")
    calls = []
    monkeypatch.setattr(plugin_backend, "check_hosts", lambda *a, **k: calls.append(a) or _not_ready())
    monkeypatch.setattr(plugin_backend, "problem_lines", lambda report: ["no answer"])
    backend = _backend(paths, monkeypatch)
    if local:
        backend.preflight("ui.example.com")
        assert calls == [] and "local_certs" in capsys.readouterr().out
    else:
        with pytest.raises(ValueError, match="Plugin DNS is not ready"):
            backend.preflight("ui.example.com")


@pytest.mark.parametrize("local", [True, False])
def test_ui_enable_dns_follows_local_certs(paths, monkeypatch, capsys, local):
    paths.caddyfile.parent.mkdir(parents=True, exist_ok=True)
    paths.caddyfile.write_text(LOCAL_CERTS if local else "{\n    email ops@example.com\n}\n")
    calls = []
    monkeypatch.setattr(ui_enable, "check_hosts", lambda *a, **k: calls.append(a) or _not_ready())
    monkeypatch.setattr(ui_enable, "problem_lines", lambda report: ["no answer"])
    if local:
        ui_enable._dns(paths, "auth.example.com")
        assert calls == [] and "local_certs" in capsys.readouterr().out
    else:
        with pytest.raises(StateError, match="stopped at DNS"):
            ui_enable._dns(paths, "auth.example.com")
