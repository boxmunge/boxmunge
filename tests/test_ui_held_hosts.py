# SPDX-License-Identifier: Apache-2.0
"""Every host the platform reserves keeps an exact Caddy site: a failed or
removing plugin's host answers 503 itself, so no project wildcard serves it."""
import os

import pytest
import yaml

from boxmunge import plugin_host
from boxmunge.ui_caddy import HELD_RESPONSE, generate

TOKEN = "a" * 64


def _site(config, host):
    start = config.index(f"{host} {{")
    return config[start:config.index("\n}\n", start)]


def test_a_held_plugin_host_gets_a_static_503_site_and_no_upstream():
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN, {"dash.example.com": "old"})
    held = _site(config, "dash.example.com")
    assert f'respond "{HELD_RESPONSE}" 503' in held
    assert "reverse_proxy" not in held and "forward_auth" not in held
    assert "boxmunge-plugin-dashboard" in _site(config, "ui.example.com")


@pytest.mark.parametrize("plugins,held", [
    ({}, {"auth.example.com": "old"}),
    ({"ui.example.com": "a"}, {"ui.example.com": "b"}),
    ({"ui.example.com": "a"}, {"dash.example.com": "a"}),
])
def test_held_hosts_never_overlap_a_route(plugins, held):
    with pytest.raises(ValueError, match="its own route"):
        generate("auth.example.com", plugins, TOKEN, held)


def test_ingress_holds_failed_and_removing_plugins_and_frees_removed_ones(paths, monkeypatch):
    paths.caddy.mkdir(parents=True, exist_ok=True)
    (paths.caddy / "compose.yml").write_text(yaml.safe_dump({"services": {"caddy": {"networks": []}}}))
    reader = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda p: reader(p, owner=os.getuid()))
    written = {}
    monkeypatch.setattr(plugin_host, "write", lambda path, body, **k: written.update({path.name: body}))
    monkeypatch.setattr(plugin_host, "docker", lambda *args: b"{}")
    monkeypatch.setattr("boxmunge.docker.caddy_reload_locked", lambda *a, **kw: None)
    entries = {name: {"phase": phase, "host": f"{name}.example.com"}
               for name, phase in (("on", "active"), ("new", "installing"), ("bad", "failed"), ("going", "removing"))}
    plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    config = written["boxmunge-ui.conf"]
    for name in ("bad", "going"):
        assert f'respond "{HELD_RESPONSE}" 503' in _site(config, f"{name}.example.com")
    for name in ("on", "new"):
        assert "reverse_proxy boxmunge-plugin-" + name in _site(config, f"{name}.example.com")
    del entries["going"]  # fully removed: its host is free again
    plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    assert "going.example.com {" not in written["boxmunge-ui.conf"]
