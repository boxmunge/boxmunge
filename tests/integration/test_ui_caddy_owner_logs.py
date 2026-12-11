# SPDX-License-Identifier: Apache-2.0
"""A signed-in owner's dashboard requests stay out of the access log CrowdSec reads.

The plugin proxy relays apid's status, so an owner's own dashboard can answer
401/403/404/409/422, which CrowdSec's HTTP scenarios count toward a ban.
The plugin host's site skips the access log only once forward_auth has let a
request through: a real Caddy adapts the generated site, and its handler
order must be forward_auth, then log_skip, then the plugin proxy. Every
request the gate refuses is still logged.
"""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge.ui_caddy import GATE_UPSTREAM, generate, plugin_upstream
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

# The pinned Caddy of caddy/floor/compose.yml.
CADDY = "caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
TOKEN = "a" * 64


def _adapt(caddyfile: str) -> dict:
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", CADDY,
         "caddy", "adapt", "--adapter", "caddyfile", "--config", "/dev/stdin"],
        input=caddyfile, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def _handlers(node):
    """Every handler in document order, nested subroutes flattened."""
    if isinstance(node, dict):
        if "handler" in node:
            yield node
        for value in node.values():
            yield from _handlers(value)
    elif isinstance(node, list):
        for item in node:
            yield from _handlers(item)


def _site(doc, host):
    for server in doc["apps"]["http"]["servers"].values():
        for route in server["routes"]:
            if any(host in m.get("host", []) for m in route.get("match", [])):
                return route
    raise AssertionError(f"no route for {host}")


def _kind(handler):
    if handler["handler"] == "vars" and handler.get("log_skip") is True:
        return "log_skip"
    if handler["handler"] == "reverse_proxy":
        dials = {u.get("dial", "") for u in handler.get("upstreams", [])}
        if dials == {GATE_UPSTREAM.replace(":8000", ":8001")}:
            return "forward_auth"
        if dials == {GATE_UPSTREAM}:
            return "gate"
        if dials == {plugin_upstream("dashboard")}:
            return "plugin"
        raise AssertionError(f"unexpected upstream {dials}")
    return None


def test_only_requests_forward_auth_admits_skip_the_access_log():
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, TOKEN, {})
    doc = _adapt(config)
    plugin = [k for k in map(_kind, _handlers(_site(doc, "ui.example.com"))) if k]
    assert plugin.count("log_skip") == 1, plugin
    order = [k for k in plugin if k != "gate"]
    assert order == ["forward_auth", "log_skip", "plugin"], plugin
    # The gate's own paths on the plugin host and the auth host are logged.
    assert "log_skip" not in [_kind(h) for h in _handlers(_site(doc, "auth.example.com"))]
    gate_paths = plugin[:plugin.index("forward_auth")]
    assert "log_skip" not in gate_paths, plugin
