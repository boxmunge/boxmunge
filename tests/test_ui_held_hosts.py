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


def _ingress_box(paths, monkeypatch):
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    (paths.caddy / "compose.yml").write_text(yaml.safe_dump({"services": {"caddy": {"networks": []}}}))
    reader = plugin_host._read_caddy
    monkeypatch.setattr(plugin_host, "_read_caddy", lambda p: reader(p, owner=os.getuid()))
    monkeypatch.setattr(plugin_host, "docker", lambda *args: b"{}")
    return paths.caddy_sites / "boxmunge-ui.conf"


def test_ingress_holds_failed_and_removing_plugins_and_frees_removed_ones(paths, monkeypatch):
    site = _ingress_box(paths, monkeypatch)
    monkeypatch.setattr("boxmunge.docker.caddy_reload_locked", lambda *a, **kw: None)
    entries = {name: {"phase": phase, "host": f"{name}.example.com"}
               for name, phase in (("on", "active"), ("new", "installing"), ("bad", "failed"), ("going", "removing"))}
    plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    config = site.read_text()
    for name in ("bad", "going"):
        assert f'respond "{HELD_RESPONSE}" 503' in _site(config, f"{name}.example.com")
    for name in ("on", "new"):
        assert "reverse_proxy boxmunge-plugin-" + name in _site(config, f"{name}.example.com")
    del entries["going"]  # fully removed: its host is free again
    plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    assert "going.example.com {" not in site.read_text()


def test_a_ui_site_caddy_rejects_is_put_back_and_cannot_block_later_reloads(paths, monkeypatch):
    from boxmunge import docker as docker_module
    site = _ingress_box(paths, monkeypatch)
    accepted = [True]
    monkeypatch.setattr(docker_module, "caddy_validate", lambda d: accepted[0])
    monkeypatch.setattr(docker_module, "container_running", lambda name: True)
    monkeypatch.setattr(docker_module, "_run", lambda *a, **kw: None)
    entries = {"on": {"phase": "active", "host": "on.example.com"}}
    plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    good = site.read_text()
    accepted[0] = False
    entries["new"] = {"phase": "active", "host": "new.example.com"}
    with pytest.raises(docker_module.CaddyConfigRejected, match="boxmunge-ui.conf"):
        plugin_host.ingress(paths, "auth.example.com", entries, TOKEN)
    assert site.read_text() == good  # what Caddy last accepted
    assert not list((paths.caddy / ".site-journal").glob("*.json"))
