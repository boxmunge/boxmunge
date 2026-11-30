# SPDX-License-Identifier: Apache-2.0
"""A fake DNS for the preflight tests: DnsLookup.ask over in-memory zones.

`recursive` is what the public resolvers see (an address stale at one of
them goes in `stale`); each authoritative server answers from `zones`
unless it is listed as lame or down."""
from __future__ import annotations

from dataclasses import dataclass, field

from boxmunge.dns_view import PUBLIC_RESOLVERS, DnsLookup
from boxmunge.dns_wire import NOERROR, NXDOMAIN, DnsError, DnsTimeout, Record, Response

RESOLVER_ADDRESSES = {a for _, addresses in PUBLIC_RESOLVERS for a in addresses}
BOX = "203.0.113.10"
BOX6 = "2001:db8::10"
OLD = "198.51.100.7"


@dataclass
class World:
    # name -> list of (rtype, value); a CNAME is ("CNAME", target)
    records: dict[str, list[tuple[str, object]]] = field(default_factory=dict)
    zones: dict[str, list[str]] = field(default_factory=dict)       # apex -> NS names
    ns_addresses: dict[str, str] = field(default_factory=dict)      # NS name -> address
    stale: dict[str, dict[str, list[tuple[str, object]]]] = field(default_factory=dict)
    down: set[str] = field(default_factory=set)                     # addresses that time out
    lame: set[str] = field(default_factory=set)                     # NS addresses not authoritative
    asked: list[tuple[str, str, str, bool]] = field(default_factory=list)

    def _zone_of(self, name: str) -> str | None:
        labels = name.split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.zones:
                return ".".join(labels[i:])
        return None

    def _answer(self, data: dict, name: str, rtype: str, *, follow: bool,
                zone: str | None) -> tuple[int, list[Record]]:
        answers: list[Record] = []
        current = name
        for _ in range(10):
            entries = data.get(current)
            if entries is None:
                return (NXDOMAIN if not answers else NOERROR), answers
            cname = [v for t, v in entries if t == "CNAME"]
            if cname and rtype != "CNAME":
                answers.append(Record(current, "CNAME", cname[0]))
                current = str(cname[0])
                if not follow and self._zone_of(current) != zone:
                    return NOERROR, answers
                continue
            answers += [Record(current, t, v) for t, v in entries if t == rtype]
            return NOERROR, answers
        return NOERROR, answers

    def ask(self, server: str, name: str, rtype: str, *, recursion: bool,
            timeout: float = 3.0) -> Response:
        self.asked.append((server, name, rtype, recursion))
        if server in self.down:
            raise DnsTimeout(f"{server} did not answer within {timeout:g}s")
        if server in RESOLVER_ADDRESSES:
            data = dict(self.records)
            data.update({n: [("NS", ns) for ns in servers] + self.records.get(n, [])
                         for n, servers in self.zones.items()})
            data.update({ns: [("A", a)] for ns, a in self.ns_addresses.items()})
            data.update(self.stale.get(server, {}))
            rcode, answers = self._answer(data, name, rtype, follow=True, zone=None)
            return Response(rcode, False, tuple(answers), ())
        zone = next((z for z, servers in self.zones.items()
                     if any(self.ns_addresses.get(s) == server for s in servers)), None)
        if zone is None:
            raise DnsError(f"{server} cannot be reached")
        if server in self.lame:
            return Response(NOERROR, False, (), ())
        in_zone = {n: v for n, v in self.records.items() if self._zone_of(n) == zone}
        rcode, answers = self._answer(in_zone, name, rtype, follow=False, zone=zone)
        return Response(rcode, True, tuple(answers), ())

    def lookup(self) -> DnsLookup:
        return DnsLookup(ask=self.ask)


def example_world(**records: list[tuple[str, object]]) -> World:
    """example.com served by ns1/ns2.example.net, with *records* (keyword
    names use _ for .), and example.com pointing at the box."""
    world = World(
        records={"example.com": [("A", BOX)], "www.example.com": [("A", BOX)]},
        zones={"example.com": ["ns1.example.net", "ns2.example.net"]},
        ns_addresses={"ns1.example.net": "93.184.216.1", "ns2.example.net": "93.184.216.2"},
    )
    world.records.update({k.replace("_", "."): v for k, v in records.items()})
    return world
