# SPDX-License-Identifier: Apache-2.0
"""What the world's DNS says a name points at: each public resolver's view,
and each authoritative server's.

Let's Encrypt validates from several vantage points, so a name is ready
only when every view agrees. Three public resolvers (PUBLIC_RESOLVERS) are
asked with recursion, each through any one of its addresses. The
authoritative servers are found by walking up the name's labels until a
public resolver returns the zone's NS set, and each of them is asked
directly, without recursion; an answer that is not authoritative (a lame
delegation) is a failure of that server. A CNAME is followed: from a
resolver its chain comes in the answer, from an authoritative server a
target outside the zone is looked up at its own zone's servers.

CAA (RFC 8659) is read from a public resolver at the name, then at each
parent in turn up to the TLD, until a name has CAA records (the relevant
set).

The resolver list can be replaced by `dns: {resolvers: [...]}` in
boxmunge.yml (dns_preflight), for a box whose provider blocks one of these.
A whole check has a time budget (`deadline`), and an address that timed out
is not asked again in the same check.

Every server that does not answer is a View with an error, never an empty
answer: an unreachable resolver must not read as "no records".
"""
from __future__ import annotations

import ipaddress
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from boxmunge.dns_wire import (
    NOERROR, NXDOMAIN, QUERY_TIMEOUT, DnsError, DnsTimeout, Response, query,
)

PUBLIC_RESOLVERS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("1.1.1.1", "1.0.0.1", "2606:4700:4700::1111")),
    ("Google", ("8.8.8.8", "8.8.4.4", "2001:4860:4860::8888")),
    ("Quad9", ("9.9.9.9", "149.112.112.112", "2620:fe::fe")),
)
CNAME_DEPTH = 8
ADDRESS_TYPES = ("A", "AAAA")

Ask = Callable[..., Response]


@dataclass(frozen=True)
class View:
    source: str                          # "Cloudflare (1.1.1.1)", "ns1.example.net (authoritative)"
    addresses: frozenset[str] = frozenset()
    cname: str | None = None             # the last target of a CNAME chain, if any
    error: str | None = None             # this source gave no usable answer


@dataclass(frozen=True)
class Caa:
    owner: str | None                    # the name the relevant set is at, None: no CAA
    records: tuple[tuple[int, str, str], ...] = ()   # (flags, tag, value)
    error: str | None = None


class OutOfTime(DnsError):
    """The check's time budget ran out."""


@dataclass
class DnsLookup:
    """One preflight's lookups. `deadline` (on `clock`) bounds them all: past
    it, every lookup fails with OutOfTime. An address that timed out once is
    skipped for the rest of the run, so one blocked resolver costs its
    timeout once, not on every lookup."""
    ask: Ask = query
    resolvers: tuple[tuple[str, tuple[str, ...]], ...] = PUBLIC_RESOLVERS
    clock: Callable[[], float] = time.monotonic
    deadline: float | None = None
    budget: str = ""                     # how the deadline was set, for its error
    _ns_cache: dict[str, tuple[str, list[str]]] = field(default_factory=dict)
    _address_cache: dict[str, tuple[str, ...]] = field(default_factory=dict)
    timed_out: set[str] = field(default_factory=set)   # addresses that timed out
    ran_out: bool = False                # the deadline passed during the run

    def _time_left(self) -> float:
        if self.deadline is None:
            return QUERY_TIMEOUT
        left = self.deadline - self.clock()
        if left <= 0:
            self.ran_out = True
            raise OutOfTime(f"the DNS preflight did not finish within {self.budget}")
        return min(QUERY_TIMEOUT, left)

    def _first(self, addresses: tuple[str, ...], name: str, rtype: str, *,
               recursion: bool) -> tuple[str, Response]:
        """The first of *addresses* to answer; DnsError naming each failure."""
        failures = []
        for address in addresses:
            if address in self.timed_out:
                failures.append(f"{address} timed out earlier in this check")
                continue
            timeout = self._time_left()
            try:
                return address, self.ask(address, name, rtype, recursion=recursion,
                                         timeout=timeout)
            except DnsTimeout as e:
                if timeout < QUERY_TIMEOUT:   # the budget ran out, not the server
                    self.ran_out = True
                    raise OutOfTime(f"the DNS preflight did not finish within "
                                    f"{self.budget}") from e
                self.timed_out.add(address)
                failures.append(str(e))
            except DnsError as e:
                failures.append(str(e))
        raise DnsError("; ".join(failures))

    def recursive(self, name: str, rtype: str) -> Response:
        """One answer from any public resolver (for lookups that only find
        servers; the views themselves ask every resolver)."""
        failures = []
        for label, addresses in self.resolvers:
            try:
                return self._first(addresses, name, rtype, recursion=True)[1]
            except OutOfTime:
                raise
            except DnsError as e:
                failures.append(f"{label}: {e}")
        raise DnsError("no public resolver answered: " + "; ".join(failures))

    def public_views(self, name: str) -> list[View]:
        return [self._public_view(label, addresses, name)
                for label, addresses in self.resolvers]

    def _public_view(self, label: str, addresses: tuple[str, ...], name: str) -> View:
        found: set[str] = set()
        cname = None
        used = addresses[0]
        for rtype in ADDRESS_TYPES:
            try:
                used, response = self._first(addresses, name, rtype, recursion=True)
            except DnsError as e:
                return View(f"{label}", error=str(e))
            if response.rcode not in (NOERROR, NXDOMAIN):
                return View(f"{label} ({used})", error=f"answered {response.rcode_name}")
            found |= {str(r.value) for r in response.records(rtype)}
            cname = _chain_end(response, name) or cname
        return View(f"{label} ({used})", frozenset(found), cname)

    def zone(self, name: str) -> tuple[str, list[str]]:
        """(the zone apex holding *name*, its NS names). DnsError when no
        zone can be found."""
        labels = name.split(".")
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            if candidate in self._ns_cache:
                return self._ns_cache[candidate]
            response = self.recursive(candidate, "NS")
            servers = sorted({str(r.value) for r in response.records("NS", candidate)})
            if servers:
                self._ns_cache[candidate] = (candidate, servers)
                return candidate, servers
        raise DnsError(f"no zone with NS records was found above {name}")

    def _server_addresses(self, server: str) -> tuple[str, ...]:
        if server in self._address_cache:
            return self._address_cache[server]
        found: list[str] = []
        for rtype in ADDRESS_TYPES:
            response = self.recursive(server, rtype)
            found += sorted(str(r.value) for r in response.records(rtype))
        if not found:
            raise DnsError(f"the name server {server} has no address")
        public = [a for a in found if _queryable(a)]
        if not public:
            raise DnsError(f"the name server {server} resolves only to addresses that "
                           f"are not public ({', '.join(found)}), so it was not asked")
        self._address_cache[server] = tuple(public)
        return self._address_cache[server]

    def authoritative_views(self, name: str, depth: int = 0) -> list[View]:
        """Each authoritative server's answer for *name*, then, for every
        CNAME target outside the zone, that target's servers' answers."""
        if depth > CNAME_DEPTH:
            return [View(f"{name} (CNAME chain)", error=f"more than {CNAME_DEPTH} CNAMEs")]
        try:
            zone, servers = self.zone(name)
        except DnsError as e:
            return [View(f"authoritative servers of {name}", error=str(e))]
        views = [self._authoritative_view(server, name) for server in servers]
        for target in sorted({v.cname for v in views if v.cname and not v.addresses}):
            views += self.authoritative_views(target, depth + 1)
        return views

    def _authoritative_view(self, server: str, name: str) -> View:
        source = f"{server} (authoritative)"
        found: set[str] = set()
        cname = None
        for rtype in ADDRESS_TYPES:
            try:
                used, response = self._first(self._server_addresses(server), name, rtype,
                                             recursion=False)
            except DnsError as e:
                return View(source, error=str(e))
            if response.rcode not in (NOERROR, NXDOMAIN):
                return View(source, error=f"answered {response.rcode_name}")
            if not response.authoritative:
                return View(source, error=f"{used} answered without authority "
                                          f"(a lame delegation)")
            end = _chain_end(response, name)
            target = end or name
            found |= {str(r.value) for r in response.records(rtype, target)}
            cname = end or cname
        return View(source, frozenset(found), cname)

    def caa(self, name: str) -> Caa:
        """RFC 8659: the name, then each parent up to and including the TLD."""
        labels = name.split(".")
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            try:
                response = self.recursive(candidate, "CAA")
            except DnsError as e:
                return Caa(None, error=str(e))
            if response.rcode not in (NOERROR, NXDOMAIN):
                return Caa(None, error=f"CAA lookup of {candidate} answered "
                                       f"{response.rcode_name}")
            records = tuple(r.value for r in response.records("CAA")
                            if isinstance(r.value, tuple))
            if records:
                return Caa(candidate, records)   # type: ignore[arg-type]
        return Caa(None)


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_EXTRA_NON_PUBLIC = tuple(ipaddress.ip_network(n) for n in ("fec0::/10", "192.88.99.0/24"))


def _queryable(address: str) -> bool:
    """A global unicast address an authoritative server may be asked at.
    is_global's ranges depend on the Python version (target 3.13), so the
    gaps are closed here: multicast, site-local, 6to4 relay, and NAT64
    addresses whose embedded IPv4 is not global."""
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast:
        return False
    if any(ip in net for net in _EXTRA_NON_PUBLIC):
        return False
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF).is_global
    return True


def _chain_end(response: Response, name: str) -> str | None:
    """Where the CNAME chain starting at *name* in *response* ends, or
    None when *name* is no CNAME."""
    targets = {r.name: str(r.value) for r in response.records("CNAME")}
    current, seen = name.lower(), set()
    while current in targets and current not in seen:
        seen.add(current)
        current = targets[current]
    return None if current == name.lower() else current
