# SPDX-License-Identifier: Apache-2.0
"""The DNS preflight: a host is ready only when every public resolver and
every authoritative server points it at this box alone, A and AAAA, and
CAA lets Let's Encrypt issue; anything it cannot ask is a refusal."""
from __future__ import annotations

import pytest

from boxmunge import dns_preflight
from boxmunge.dns_caa import caa_problem, caa_warning
from boxmunge.dns_preflight import (
    FLAG, check_host, dns_pending, dns_ready, problem_lines,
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
    assert any(server == "93.184.216.1" and not rd for server, *_, rd in world.asked)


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
    world.ns_addresses["ns3.example.net"] = "93.184.216.3"
    world.lame.add("93.184.216.3")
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
    world.ns_addresses["ns.example.org.net"] = "93.184.216.9"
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
    (((0, "issue", "letsencrypt.org; validationmethods=dns-01"),), "validate only by dns-01"),
    (((0, "issue", "letsencrypt.org; validationmethods=dns-01,tls-alpn-01"),), None),
], ids=["none", "le", "le-params", "iodef-only", "other-ca", "no-ca", "critical",
        "dns-01-only", "alpn-allowed"])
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
    assert problem_lines(report) == ["this box's own addresses or resolvers are unknown: no "
                                     "interface on this box has a public address"]


def _stub(monkeypatch, world) -> None:
    monkeypatch.setattr(dns_preflight, "box_addresses", lambda _p: ([BOX, BOX6], "test"))
    monkeypatch.setattr(dns_preflight, "check_hosts",
                        lambda paths, hosts, **kw: real_check_hosts(paths, hosts, world.lookup(), **kw))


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
                                  "printer.home.arpa", "127.0.0.1", "10.0.0.5", "fe80::1"])
def test_names_from_caddys_local_ca_are_skipped(host) -> None:
    check = check_host(example_world().lookup(), host, BOXES)
    assert check.ready and "local CA" in check.skipped


def test_a_self_signed_box_runs_no_preflight(paths, monkeypatch, capsys) -> None:
    paths.caddyfile.write_text("{\n    email a@example.com\n    local_certs\n}\n")
    monkeypatch.setattr(dns_preflight, "check_hosts", lambda *a: pytest.fail("checked"))
    assert dns_ready(paths, "myapp", ["example.com"], command="promote")
    assert "local_certs" in capsys.readouterr().out


def test_a_public_ip_host_is_checked_as_certmagic_sends_it_to_acme() -> None:
    from boxmunge.dns_preflight import local_ca
    assert not local_ca("8.8.8.8") and local_ca("192.168.1.2")


def test_an_accounturi_is_warned_not_refused() -> None:
    caa = Caa("example.com", ((0, "issue", "letsencrypt.org; accounturi=https://acme-v02"
                                           ".api.letsencrypt.org/acme/acct/1"),))
    assert caa_problem("example.com", caa) is None
    assert "only to the ACME account" in caa_warning("example.com", caa)


def test_caa_at_the_tld_counts() -> None:
    world = example_world()
    world.records["com"] = [("CAA", (0, "issue", "sectigo.com"))]
    assert any("CAA at com allows only sectigo.com" in p
               for p in _problems(world, "www.example.com"))


def test_a_secondary_without_the_record_yet_refuses_naming_it() -> None:
    """P1: ns1 has the new name, ns2 has not got it yet (NXDOMAIN)."""
    world = example_world(new_example_com=[("A", BOX)])
    world.zones["example.com"] = ["ns1.example.net", "ns2.example.net"]
    real_answer = world._answer

    def lagging(data, name, rtype, *, follow, zone):
        if name == "new.example.com" and world.asked[-1][0] == "93.184.216.2":
            return 3, []   # NXDOMAIN at ns2
        return real_answer(data, name, rtype, follow=follow, zone=zone)
    world._answer = lagging
    problems = _problems(world, "new.example.com")
    assert problems == ["new.example.com: ns2.example.net (authoritative) has no A or AAAA "
                        "record for it yet (not updated, or a cached NXDOMAIN)"]


def test_a_resolver_holding_a_cached_nxdomain_refuses_naming_it() -> None:
    world = example_world(new_example_com=[("A", BOX)])
    world.stale["8.8.8.8"] = {}
    real_ask = world.ask

    def ask(server, name, rtype, *, recursion, timeout=3.0):
        if server == "8.8.8.8" and name == "new.example.com":
            world.asked.append((server, name, rtype, recursion))
            from boxmunge.dns_wire import Response
            return Response(3, False, (), ())
        return real_ask(server, name, rtype, recursion=recursion, timeout=timeout)
    from boxmunge.dns_view import DnsLookup
    check = check_host(DnsLookup(ask=ask), "new.example.com", BOXES)
    assert list(check.problems) == ["new.example.com: Google (8.8.8.8) has no A or AAAA "
                                    "record for it yet (not updated, or a cached NXDOMAIN)"]


def test_a_proxied_host_skips_only_the_address_match(paths, monkeypatch, capsys) -> None:
    world = example_world(www_example_com=[("A", OLD)])
    _stub(monkeypatch, world)
    assert dns_ready(paths, "myapp", ["example.com", "www.example.com"], command="promote",
                     proxied=["www.example.com"])
    out = capsys.readouterr().out
    assert "www.example.com: proxied (manifest proxied_hosts): address match not checked" in out
    assert "example.com point only at this box" in out
    # still refused when it does not resolve
    lagging = example_world(www_example_com=[])
    check = check_host(lagging.lookup(), "www.example.com", BOXES, proxied=True)
    assert check.proxied and "does not resolve" in check.problems[-1]


def test_one_blocked_resolver_costs_its_timeout_once() -> None:
    world = example_world()
    world.down |= {"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}
    lookup = world.lookup()
    check_host(lookup, "example.com", BOXES)
    asked_blocked = [a for a in world.asked if a[0] == "1.1.1.1"]
    assert len(asked_blocked) == 1


def test_the_check_stops_at_its_deadline(paths, monkeypatch) -> None:
    from boxmunge import dns_preflight as dp
    world = example_world()
    now = [0.0]

    def slow_ask(*a, **k):
        now[0] += 7.0
        return world.ask(*a, **k)
    from boxmunge.dns_view import DnsLookup
    monkeypatch.setattr(dp, "box_addresses", lambda _p: ([BOX], "test"))
    report = real_check_hosts(paths, ["example.com", "www.example.com"],
                              DnsLookup(ask=slow_ask, clock=lambda: now[0]))
    assert not report.ready
    assert problem_lines(report)[0].startswith("DNS check timed out after 20s for example.com")


def test_configured_resolvers_replace_the_public_ones(paths) -> None:
    from boxmunge.dns_preflight import resolvers
    paths.config_file.write_text('hostname: b.example.com\nadmin_email: a@example.com\n'
                                 'dns:\n  resolvers: ["192.0.2.53"]\n')
    assert resolvers(paths) == (("192.0.2.53", ("192.0.2.53",)),)
    paths.config_file.write_text('hostname: b.example.com\nadmin_email: a@example.com\n'
                                 'dns:\n  resolvers: [nope]\n')
    from boxmunge.config import ConfigError
    with pytest.raises(ConfigError, match="'dns' in .* must be"):
        resolvers(paths)


def _cname_world():
    world = example_world(www_example_com=[("CNAME", "edge.example.org")],
                          edge_example_org=[("A", BOX)])
    world.zones["example.org"] = ["ns.example.org.net"]
    world.ns_addresses["ns.example.org.net"] = "93.184.216.9"
    return world


@pytest.mark.parametrize("proxied", [False, True], ids=["direct", "proxied"])
def test_a_cname_into_another_zone_pointing_here_is_ready(proxied) -> None:
    """N1: the example.com servers answer only the CNAME; that is not lagging."""
    check = check_host(_cname_world().lookup(), "www.example.com", BOXES, proxied=proxied)
    assert check.ready, check.problems


def test_a_lagging_secondary_without_a_cname_still_refuses() -> None:
    world = _cname_world()
    real_answer = world._answer

    def lagging(data, name, rtype, *, follow, zone):
        if name == "edge.example.org" and world.asked[-1][0] == "93.184.216.9":
            return 3, []
        return real_answer(data, name, rtype, follow=follow, zone=zone)
    world._answer = lagging
    check = check_host(world.lookup(), "www.example.com", BOXES)
    assert any("ns.example.org.net (authoritative) has no A or AAAA record" in p
               for p in check.problems)


def test_a_timeout_is_one_headline_without_the_dns_advice(paths, monkeypatch, capsys) -> None:
    from boxmunge.dns_view import DnsLookup
    world = example_world()
    world.down |= {"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"}
    now = [0.0]

    def slow_ask(server, *a, **k):
        now[0] += 3.0
        return world.ask(server, *a, **k)
    monkeypatch.setattr(dns_preflight, "box_addresses", lambda _p: ([BOX], "test"))
    monkeypatch.setattr(dns_preflight, "check_hosts", lambda paths_, hosts, **kw: (
        real_check_hosts(paths_, hosts, DnsLookup(ask=slow_ask, clock=lambda: now[0]), **kw)))
    assert not dns_ready(paths, "myapp", ["example.com", "www.example.com"],
                         command="promote")
    err = capsys.readouterr().err
    assert "refused by the DNS preflight: DNS check timed out after 20s for example.com: " \
           "1.0.0.1, 1.1.1.1, 2606:4700:4700::1111." in err
    assert "not checked in time" not in err and "Point the A and AAAA" not in err
    assert "dns.resolvers" in err


def test_loopback_resolvers_are_refused_and_private_ones_warned(paths, capsys) -> None:
    from boxmunge.config import ConfigError
    from boxmunge.dns_preflight import resolvers
    base = 'hostname: b.example.com\nadmin_email: a@example.com\n'
    paths.config_file.write_text(base + 'dns:\n  resolvers: ["127.0.0.53"]\n')
    with pytest.raises(ConfigError, match="loopback"):
        resolvers(paths)
    paths.config_file.write_text(base + 'dns:\n  resolvers: ["10.0.0.2"]\n')
    assert resolvers(paths) == (("10.0.0.2", ("10.0.0.2",)),)
    assert "WARNING: dns.resolvers lists the private address(es) 10.0.0.2" in (
        capsys.readouterr().err)


def _hostile_ns_world():
    from boxmunge.dns_wire import DnsError
    world = example_world()
    real = world.ask

    def ask(server, name, rtype, *, recursion, timeout=3.0):
        if rtype == "NS" and name == "example.com":
            raise DnsError("1.1.1.1: a name in the reply has a label that is not "
                           "printable ASCII")
        return real(server, name, rtype, recursion=recursion, timeout=timeout)
    world.ask = ask
    return world


def test_a_malformed_dns_answer_is_a_refusal_naming_the_host_not_an_exception() -> None:
    check = check_host(_hostile_ns_world().lookup(), "example.com", BOXES)
    assert not check.ready
    assert any("example.com" in p and "not printable ASCII" in p for p in check.problems)


def test_a_malformed_answer_for_one_host_does_not_stop_the_next(paths, monkeypatch) -> None:
    monkeypatch.setattr(dns_preflight, "box_addresses", lambda _p: ([BOX, BOX6], "test"))
    world = example_world(other_example_org=[("A", BOX)])
    world.zones["example.org"] = ["ns1.example.net"]
    real = world.ask

    def ask(server, name, rtype, *, recursion, timeout=3.0):
        if name == "example.com" and rtype == "NS":
            from boxmunge.dns_wire import DnsError
            raise DnsError("a name in the reply has a label that is not printable ASCII")
        return real(server, name, rtype, recursion=recursion, timeout=timeout)
    world.ask = ask
    checks = {c.host: c for c in real_check_hosts(
        paths, ["example.com", "example.org"], world.lookup()).hosts}
    assert not checks["example.com"].ready
    assert "example.org" in checks and not any(
        "example.com" in p for p in checks["example.org"].problems)


def test_dns_pending_goes_ahead_past_a_malformed_answer(paths, monkeypatch, capsys) -> None:
    monkeypatch.setattr(dns_preflight, "box_uses_local_certs", lambda p: False)
    _stub(monkeypatch, _hostile_ns_world())
    with dns_pending(True):
        assert dns_ready(paths, "shop", ["example.com"], command="promote")
    assert "not printable ASCII" in capsys.readouterr().err
    assert not dns_ready(paths, "shop", ["example.com"], command="promote")


def test_an_ns_that_resolves_to_a_non_public_address_is_not_asked() -> None:
    world = example_world()
    world.ns_addresses = {"ns1.example.net": "127.0.0.1", "ns2.example.net": "10.0.0.5"}
    problems = _problems(world)
    assert any("resolves only to addresses that are not public" in p for p in problems)
    assert not any(server in ("127.0.0.1", "10.0.0.5") for server, *_ in world.asked)


@pytest.mark.parametrize("address", ["224.0.0.1", "ff02::1", "64:ff9b::7f00:1", "fec0::1",
                                     "192.88.99.1"])
def test_ns_addresses_that_are_not_global_unicast_are_not_asked(address) -> None:
    world = example_world()
    world.ns_addresses = {"ns1.example.net": address, "ns2.example.net": address}
    assert any("not public" in p for p in _problems(world))
    assert not any(server == address for server, *_ in world.asked)
