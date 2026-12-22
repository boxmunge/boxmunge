"""health's ipv6-edge row: IPv6 visitors reach Caddy as themselves."""
from __future__ import annotations

import pytest

from boxmunge.dns_view import View
from boxmunge.domain_index import DEPLOYED, PRODUCTION, Domain, ProjectDomains
from boxmunge.health_checks import ipv6_edge as m

V6 = "2001:db8:5::10"
EDGE = {"GlobalIPv6Address": "fd62:6d65:6467::2", "GwPriority": 100}
PROXY = {"GlobalIPv6Address": "", "GwPriority": 0}


def _no_dns(*a, **kw):
    raise AssertionError("no DNS lookup when nothing is wrong")


@pytest.fixture
def box(paths, monkeypatch):
    """A dual-stack box whose path is healthy; tests break one piece."""
    state = {"here": [V6], "networks": {"boxmunge-edge": dict(EDGE), "boxmunge-proxy": PROXY},
             "daemon": {}, "answers": True, "aaaa": {}, "dns_error": None}
    monkeypatch.setattr(m, "public_ipv6", lambda p: state["here"])
    monkeypatch.setattr(m, "caddy_networks", lambda: state["networks"])
    monkeypatch.setattr(m, "daemon_doc", lambda: state["daemon"])
    monkeypatch.setattr(m, "loopback_answers", lambda: state["answers"])
    state["routed"] = True
    monkeypatch.setattr(m, "has_default_route6", lambda: state["routed"])
    monkeypatch.setattr("boxmunge.domain_index.collect", lambda p: [ProjectDomains(
        "shop", DEPLOYED, None, (Domain("shop.example.com", "shop", PRODUCTION),
                                 Domain("*.shop.example.com", "shop", PRODUCTION),
                                 Domain("v4.example.com", "shop", PRODUCTION)))])
    monkeypatch.setattr("boxmunge.dns_preflight.resolvers", lambda p: (("R", ("192.0.2.53",)),))

    def views(self, name):
        assert not name.startswith("*."), "a wildcard is never looked up"
        if state["dns_error"]:
            return [View("R", error=state["dns_error"])]
        return [View("R", frozenset(state["aaaa"].get(name, ())))]
    monkeypatch.setattr("boxmunge.dns_view.DnsLookup.public_views", views)
    return state


def test_a_box_without_public_ipv6_is_ok_and_probes_nothing(paths, box, monkeypatch) -> None:
    box["here"] = []
    monkeypatch.setattr(m, "caddy_networks", lambda: pytest.fail("no docker call"))
    check = m.check_ipv6_edge(paths)
    assert (check.status, check.detail) == ("ok", "this box has no public IPv6 address")


def test_a_working_path_is_ok_without_dns(paths, box, monkeypatch) -> None:
    monkeypatch.setattr(m, "aaaa_here", _no_dns)
    check = m.check_ipv6_edge(paths)
    assert (check.status, check.detail) == ("ok", "IPv6 visitors reach Caddy with their own address")


def test_caddy_off_the_edge_network_with_aaaa_here_warns(paths, box) -> None:
    del box["networks"]["boxmunge-edge"]
    box["aaaa"] = {"shop.example.com": {"203.0.113.5", V6}, "v4.example.com": {"203.0.113.5"}}
    check = m.check_ipv6_edge(paths)
    assert check.status == "warn"
    assert check.detail.startswith(m.SUMMARY + " AAAA records for shop.example.com point at "
                                   "this box, but Caddy is not on the boxmunge-edge network")
    assert "one internal address" in check.detail and "install.sh again" in check.detail
    assert "v4.example.com" not in check.detail


def test_a_gap_without_any_aaaa_here_is_ok_but_named(paths, box) -> None:
    box["networks"]["boxmunge-edge"]["GlobalIPv6Address"] = ""
    box["aaaa"] = {"shop.example.com": {"2001:db8:99::1"}}   # elsewhere
    check = m.check_ipv6_edge(paths)
    assert check.status == "ok"
    assert check.detail.startswith("no site's AAAA record points here")
    assert "has no IPv6" in check.detail


def test_a_gap_whose_aaaa_cannot_be_looked_up_warns(paths, box) -> None:
    box["answers"] = False
    box["dns_error"] = "timed out"
    check = m.check_ipv6_edge(paths)
    assert check.status == "warn"
    assert "nothing answers on [::1]:443" in check.detail and "timed out" in check.detail


def test_an_unknown_probe_warns(paths, box, monkeypatch) -> None:
    def broken():
        raise m._Unknown("`docker inspect boxmunge-caddy` failed: busy")
    monkeypatch.setattr(m, "caddy_networks", broken)
    check = m.check_ipv6_edge(paths)
    assert check.status == "warn" and "could not be checked" in check.detail


# --- what counts as a gap ----------------------------------------------------

def _problems(networks, daemon=None, answers=True):
    return m.edge_problems(networks, daemon or {}, answers=lambda: answers)


def test_no_problem_on_a_good_edge() -> None:
    assert _problems({"boxmunge-edge": EDGE, "boxmunge-proxy": PROXY}) == []


def test_ip6tables_off_is_a_gap_even_with_an_address() -> None:
    [problem] = _problems({"boxmunge-edge": EDGE}, {"ip6tables": False})
    assert problem.startswith('"ip6tables": false in daemon.json')
    assert "restarts every container" in problem


def test_another_network_outranking_the_edge_is_a_gap() -> None:
    [problem] = _problems({"boxmunge-edge": EDGE, "x": {"GwPriority": 200}})
    assert "outranks boxmunge-edge" in problem


def test_a_dead_loopback_listener_is_a_gap() -> None:
    [problem] = _problems({"boxmunge-edge": EDGE}, answers=False)
    assert "nothing answers on [::1]:443" in problem and "compose.override.yml up -d" in problem


def test_with_docker_proxy_off_the_loopback_is_not_probed() -> None:
    def never():
        raise AssertionError("Docker serves no IPv6 loopback without docker-proxy")
    assert m.edge_problems({"boxmunge-edge": EDGE}, {"userland-proxy": False}, answers=never) == []


def test_the_daemon_json_reader(tmp_path) -> None:
    assert m.daemon_doc(tmp_path / "none.json") == {}
    (tmp_path / "d.json").write_text('{"ip6tables": false}')
    assert m.daemon_doc(tmp_path / "d.json") == {"ip6tables": False}
    (tmp_path / "bad.json").write_text("{")
    with pytest.raises(m._Unknown, match="cannot be read"):
        m.daemon_doc(tmp_path / "bad.json")


def test_public_ipv6_keeps_only_ipv6(paths, monkeypatch) -> None:
    monkeypatch.setattr("boxmunge.box_addresses.box_addresses",
                        lambda p: (["203.0.113.5", V6], "interfaces"))
    assert m.public_ipv6(paths) == [V6]


def test_the_row_is_registered(paths) -> None:
    from boxmunge.commands.health_cmd import _checks
    assert "ipv6-edge" in [name for name, _ in _checks(paths)]


def test_a_lost_ipv6_default_route_warns_whatever_the_dns(paths, box, monkeypatch) -> None:
    box["routed"] = False
    monkeypatch.setattr(m, "aaaa_here", _no_dns)
    check = m.check_ipv6_edge(paths)
    assert check.status == "warn"
    assert check.detail.startswith("This box has a public IPv6 address but no IPv6 default route")
    assert "accept_ra" in check.detail
    assert "systemd-networkd" in check.detail and "stays 0" in check.detail


@pytest.mark.parametrize(("stdout", "routed"), [
    ('[{"dst":"default","gateway":"fe80::1","dev":"eth0","protocol":"ra"}]', True),
    ("[]", False),
    ("", False),
])
def test_the_default_route_reader(monkeypatch, stdout, routed) -> None:
    import subprocess

    def run(cmd, **kw):
        assert cmd == ["ip", "-6", "-j", "route", "show", "default"]
        return subprocess.CompletedProcess(cmd, 0, stdout, "")
    monkeypatch.setattr(m.subprocess, "run", run)
    assert m.has_default_route6() is routed
