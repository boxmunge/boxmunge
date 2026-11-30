# SPDX-License-Identifier: Apache-2.0
"""The DNS preflight: a host is ready only when every public resolver and
every authoritative server points it at this box alone, A and AAAA, and
CAA lets Let's Encrypt issue; anything it cannot ask is a refusal."""
from __future__ import annotations

import pytest

from boxmunge import dns_preflight
from boxmunge.dns_preflight import (
    FLAG, caa_problem, check_host, dns_pending, dns_ready, problem_lines,
)
from boxmunge.dns_preflight import check_hosts as real_check_hosts
from boxmunge.dns_view import Caa
from tests.dns_world import BOX, BOX6, OLD, example_world

BOXES = frozenset({BOX, BOX6})


def _problems(world, host="example.com"):
    return list(check_host(world.lookup(), host, BOXES).problems)


def test_a_host_pointing_here_everywhere_is_ready() -> None:
    world = example_world(example_com=[("A", BOX), ("AAAA", BOX6)])
    check = check_host(world.lookup(), "example.com", BOXES)
    assert check.ready, check.problems
    sources = [v.source for v in check.views]
    assert any("Cloudflare" in s for s in sources) and any("Quad9" in s for s in sources)
    assert {"ns1.example.net (authoritative)", "ns2.example.net (authoritative)"} <= set(sources)
    # the authoritative servers were asked without recursion
    assert any(server == "192.0.2.1" and not rd for server, *_, rd in world.asked)


def test_a_stale_aaaa_refuses_even_when_the_a_is_right() -> None:
    world = example_world(example_com=[("A", BOX), ("AAAA", "2001:db8:dead::1")])
    problems = _problems(world)
    assert problems
    assert all("AAAA 2001:db8:dead::1, which is not this box" in p for p in problems)


def test_one_resolver_still_serving_the_old_address_refuses() -> None:
    world = example_world()
    world.stale["8.8.8.8"] = {"example.com": [("A", OLD)]}
    problems = _problems(world)
    assert problems == [f"example.com: Google (8.8.8.8) returns A {OLD}, which is not this box"]


def test_an_authoritative_server_still_serving_the_old_address_refuses() -> None:
    world = example_world()
    world.zones["example.com"] = ["ns1.example.net", "ns2.example.net", "ns3.example.net"]
    world.ns_addresses["ns3.example.net"] = "192.0.2.3"
    world.lame.add("192.0.2.3")
    problems = _problems(world)
    assert len(problems) == 1 and "ns3.example.net (authoritative) gave no answer" in problems[0]
    assert "lame delegation" in problems[0]


def test_an_unreachable_resolver_refuses_naming_it() -> None:
    world = example_world()
    world.down |= {"9.9.9.9", "149.112.112.112", "2620:fe::fe"}
    problems = _problems(world)
    assert len(problems) == 1
    assert problems[0].startswith("example.com: Quad9 gave no answer")
    assert "cannot be shown to point here" in problems[0]


def test_a_name_that_does_not_resolve_refuses() -> None:
    world = example_world()
    assert "example.com: does not resolve" in _problems(world, "new.example.com")[-1]


def test_a_cname_out_of_the_zone_is_followed_to_its_own_servers() -> None:
    world = example_world(www_example_com=[("CNAME", "edge.example.org")],
                          edge_example_org=[("A", OLD)])
    world.zones["example.org"] = ["ns.example.org.net"]
    world.ns_addresses["ns.example.org.net"] = "192.0.2.9"
    check = check_host(world.lookup(), "www.example.com", BOXES)
    assert not check.ready
    assert any("ns.example.org.net (authoritative) returns A" in p for p in check.problems)
    assert any("Cloudflare" in p and OLD in p for p in check.problems)


@pytest.mark.parametrize("records, problem", [
    ((), None),
    (((0, "issue", "letsencrypt.org"),), None),
    (((0, "issue", "letsencrypt.org; validationmethods=http-01"),), None),
    (((0, "iodef", "mailto:sec@example.com"),), None),
    (((0, "issue", "sectigo.com"),), "allows only sectigo.com"),
    (((0, "issue", ";"),), "allows only (no CA)"),
    (((128, "tbs", "x"),), "critical tag"),
], ids=["none", "le", "le-params", "iodef-only", "other-ca", "no-ca", "critical"])
def test_caa(records, problem) -> None:
    found = caa_problem("www.example.com", Caa("example.com" if records else None, records))
    assert (found is None) if problem is None else (problem in found)


def test_caa_is_read_at_the_nearest_name_that_has_it() -> None:
    world = example_world(example_com=[("A", BOX), ("CAA", (0, "issue", "sectigo.com"))])
    problems = _problems(world, "www.example.com")
    assert problems == ['www.example.com: CAA at example.com allows only sectigo.com; add '
                        'example.com. CAA 0 issue "letsencrypt.org"']


def test_a_wildcard_host_is_skipped_and_says_why() -> None:
    check = check_host(example_world().lookup(), "*.example.com", BOXES)
    assert check.ready and "DNS-01" in check.skipped
    assert check_host(example_world().lookup(), "staging.*.example.com", BOXES).skipped


def test_unknown_box_addresses_refuse(paths, monkeypatch) -> None:
    from boxmunge.box_addresses import BoxAddressError

    def none(_paths):
        raise BoxAddressError("no interface on this box has a public address")
    monkeypatch.setattr(dns_preflight, "box_addresses", none)
    report = real_check_hosts(paths, ["example.com"], example_world().lookup())
    assert not report.ready
    assert problem_lines(report) == ["this box's own addresses are unknown: no interface on "
                                     "this box has a public address"]


def _stub(monkeypatch, world) -> None:
    monkeypatch.setattr(dns_preflight, "box_addresses", lambda _p: ([BOX, BOX6], "test"))
    monkeypatch.setattr(dns_preflight, "check_hosts",
                        lambda paths, hosts: real_check_hosts(paths, hosts, world.lookup()))


def test_the_refusal_names_host_record_box_and_flag(paths, monkeypatch, capsys) -> None:
    world = example_world(example_com=[("A", OLD)])
    _stub(monkeypatch, world)
    assert not dns_ready(paths, "myapp", ["Example.com."], command="promote")
    err = capsys.readouterr().err
    assert "ERROR: promote myapp refused by the DNS preflight" in err
    assert f"This box is {BOX}, {BOX6}" in err
    assert f"example.com: Cloudflare (1.1.1.1) returns A {OLD}, which is not this box" in err
    assert f"promote myapp {FLAG}" in err and "promote myapp --dry-run" in err


def test_dns_pending_goes_ahead_and_says_how_to_watch_and_retry(paths, monkeypatch,
                                                                 capsys) -> None:
    _stub(monkeypatch, example_world(example_com=[("A", OLD)]))
    with dns_pending(True):
        assert dns_ready(paths, "myapp", ["example.com"], command="prod-deploy")
    out = capsys.readouterr()
    assert "WARNING: prod-deploy myapp goes ahead (--dns-pending)" in out.err
    assert "boxmunge tls-log myapp" in out.err and "boxmunge certs retry myapp" in out.err
    assert "nothing to override" not in out.out


def test_dns_pending_with_nothing_to_override_says_so(paths, monkeypatch, capsys) -> None:
    _stub(monkeypatch, example_world())
    with dns_pending(True):
        assert dns_ready(paths, "myapp", ["example.com", "www.example.com"], command="stage")
    out = capsys.readouterr().out
    assert "DNS preflight: example.com, www.example.com point only at this box" in out
    assert f"{FLAG}: nothing to override: every host already points at this box" in out


def test_hosts_that_are_not_a_list_of_names_refuse(paths, capsys) -> None:
    assert not dns_ready(paths, "myapp", None, command="promote")
    assert "'hosts' is not a list of hostnames" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["localhost", "canary.localhost", "nas.local", "a.internal",
                                  "printer.home.arpa", "203.0.113.10", "2001:db8::1"])
def test_names_from_caddys_local_ca_are_skipped(host) -> None:
    check = check_host(example_world().lookup(), host, BOXES)
    assert check.ready and "local CA" in check.skipped


def test_a_self_signed_box_runs_no_preflight(paths, monkeypatch, capsys) -> None:
    paths.caddyfile.write_text("{\n    email a@example.com\n    local_certs\n}\n")
    monkeypatch.setattr(dns_preflight, "check_hosts", lambda *a: pytest.fail("checked"))
    assert dns_ready(paths, "myapp", ["example.com"], command="promote")
    assert "local_certs" in capsys.readouterr().out
