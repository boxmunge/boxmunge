# SPDX-License-Identifier: Apache-2.0
"""health's caddy-ingress row errors when Caddy lacks the dashboard's networks."""
from boxmunge import plugin_host
from boxmunge.health_checks import caddy_ingress as row
from boxmunge.health_checks import ipv6_edge


def _ui(monkeypatch, wanted):
    monkeypatch.setattr(plugin_host, "desired_networks", lambda paths: wanted)


def test_skipped_until_the_ui_is_set_up(paths, monkeypatch):
    _ui(monkeypatch, [])
    assert row.check_caddy_ingress(paths).status == "skip"


def test_ok_when_caddy_is_on_every_network(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks",
                        lambda: {"boxmunge-gate-ingress": {}, "boxmunge-plugin-d-ingress": {}, "x": {}})
    assert row.check_caddy_ingress(paths).status == "ok"


def test_error_names_the_missing_network(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress", "boxmunge-plugin-d-ingress"])
    monkeypatch.setattr(ipv6_edge, "caddy_networks", lambda: {"boxmunge-gate-ingress": {}})
    check = row.check_caddy_ingress(paths)
    assert check.status == "error"
    assert "boxmunge-plugin-d-ingress" in check.detail and "boxmunge-gate-ingress" not in check.detail


def test_error_when_caddy_cannot_be_inspected(paths, monkeypatch):
    _ui(monkeypatch, ["boxmunge-gate-ingress"])
    def boom():
        raise ipv6_edge._Unknown("no container")
    monkeypatch.setattr(ipv6_edge, "caddy_networks", boom)
    assert row.check_caddy_ingress(paths).status == "error"
