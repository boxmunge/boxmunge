# SPDX-License-Identifier: Apache-2.0
"""The DNS preflight: do a release's hosts point at this box, so Let's
Encrypt can validate them?

promote and prod-deploy check the release's manifest hosts, stage its
`staging.` hosts, and `certs retry` the hosts it retries, before anything
changes. A host is ready when:
- every public resolver and every authoritative server answers
  (dns_view), and each address any of them gives, A and AAAA alike, is
  this box's (box_addresses). Let's Encrypt prefers IPv6, so an AAAA left
  pointing at the old hosting fails validation even when the A is right;
- it resolves at all;
- its CAA records, if any, let letsencrypt.org issue (RFC 8659).

A server that does not answer is a refusal with that reason, never a pass.
A wildcard host is not checked (its certificate needs a DNS-01 challenge,
which boxmunge does not configure), nor is a name Caddy issues from its own
local CA (localhost, *.localhost, *.local, *.internal, *.home.arpa, an IP
address), nor anything on a box installed with --self-signed-tls
(local_certs); each says so.

Refused unless the command was given --dns-pending (dns_pending), which
goes ahead with the problems printed as warnings and says how to watch
issuance and retry it. Caddy keeps retrying a name it could not validate
(after 1, 2, 2, 5, 10 minutes, ...), so going ahead early is safe; it is
refused by default because the site is then served without a valid
certificate until DNS is right.
"""
from __future__ import annotations

import ipaddress
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from boxmunge.box_addresses import BoxAddressError, box_addresses
from boxmunge.dns_view import Caa, DnsLookup, View
from boxmunge.paths import BoxPaths

FLAG = "--dns-pending"
LOCAL_CA_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
LE_CAA_DOMAIN = "letsencrypt.org"
KNOWN_CAA_TAGS = frozenset({"issue", "issuewild", "iodef", "issuemail", "issuevmc",
                            "contactemail", "contactphone"})


@dataclass(frozen=True)
class HostCheck:
    host: str
    views: tuple[View, ...] = ()
    caa: Caa | None = None
    problems: tuple[str, ...] = ()
    skipped: str | None = None     # why the host was not checked

    @property
    def ready(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "ready": self.ready, "problems": list(self.problems),
            "skipped": self.skipped,
            "views": [{"source": v.source, "addresses": sorted(v.addresses),
                       "cname": v.cname, "error": v.error} for v in self.views],
            "caa": None if self.caa is None else {
                "owner": self.caa.owner, "error": self.caa.error,
                "records": [{"flags": f, "tag": t, "value": v} for f, t, v in self.caa.records]},
        }


@dataclass(frozen=True)
class DnsReport:
    box: tuple[str, ...]
    box_source: str
    hosts: tuple[HostCheck, ...] = ()
    error: str | None = None       # the check could not run at all

    @property
    def ready(self) -> bool:
        return self.error is None and all(h.ready for h in self.hosts)

    def to_dict(self) -> dict[str, Any]:
        return {"ready": self.ready, "box_addresses": list(self.box),
                "box_addresses_from": self.box_source, "error": self.error,
                "hosts": [h.to_dict() for h in self.hosts]}


def _address_problems(host: str, views: list[View], box: frozenset[str]) -> list[str]:
    problems = []
    for view in views:
        if view.error is not None:
            problems.append(f"{host}: {view.source} gave no answer ({view.error}), so "
                            f"it cannot be shown to point here")
            continue
        elsewhere = sorted(view.addresses - box)
        if elsewhere:
            kinds = " and ".join(sorted({"AAAA" if ":" in a else "A" for a in elsewhere}))
            problems.append(f"{host}: {view.source} returns {kinds} "
                            f"{', '.join(elsewhere)}, which is not this box")
    answered = [v for v in views if v.error is None]
    if answered and not any(v.addresses for v in answered):
        problems.append(f"{host}: does not resolve (no A or AAAA record at any server)")
    return problems


def caa_problem(host: str, caa: Caa) -> str | None:
    """Why CAA stops Let's Encrypt issuing for *host*, or None."""
    if caa.error is not None:
        return f"{host}: its CAA records cannot be read ({caa.error})"
    if caa.owner is None:
        return None
    critical = sorted({t for f, t, _ in caa.records if f & 0x80 and t not in KNOWN_CAA_TAGS})
    if critical:
        return (f"{host}: CAA at {caa.owner} has a critical tag no CA may ignore "
                f"({', '.join(critical)}), so Let's Encrypt will not issue")
    issuers = [v.split(";", 1)[0].strip().lower() for _, t, v in caa.records if t == "issue"]
    if issuers and LE_CAA_DOMAIN not in issuers:
        return (f"{host}: CAA at {caa.owner} allows only "
                f"{', '.join(i or '(no CA)' for i in issuers)}; add "
                f'{caa.owner}. CAA 0 issue "{LE_CAA_DOMAIN}"')
    return None


def local_ca(host: str) -> bool:
    """Whether Caddy issues *host* from its own local CA (no ACME, no public
    DNS): localhost, the names under LOCAL_CA_SUFFIXES, and IP addresses."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return host == "localhost" or host.endswith(LOCAL_CA_SUFFIXES)


def box_uses_local_certs(paths: BoxPaths) -> bool:
    """Whether the Caddyfile has `local_certs` (an install with
    --self-signed-tls): every certificate comes from Caddy's local CA. The
    Caddyfile is root's (caddy/ is root:deploy 0750), so deploy cannot
    plant it."""
    try:
        text = paths.caddyfile.read_text()
    except FileNotFoundError:
        return False
    return any(line.split("#", 1)[0].strip() == "local_certs" for line in text.splitlines())


def check_host(lookup: DnsLookup, host: str, box: frozenset[str]) -> HostCheck:
    if "*" in host:
        return HostCheck(host, skipped="a wildcard host needs a DNS-01 challenge, which "
                                       "boxmunge does not configure; not checked")
    if local_ca(host):
        return HostCheck(host, skipped="Caddy issues it from its own local CA, without "
                                       "public DNS; not checked")
    views = lookup.public_views(host) + lookup.authoritative_views(host)
    caa = lookup.caa(host)
    problems = _address_problems(host, views, box)
    wrong_caa = caa_problem(host, caa)
    if wrong_caa is not None:
        problems.append(wrong_caa)
    return HostCheck(host, tuple(views), caa, tuple(problems))


def check_hosts(paths: BoxPaths, hosts: list[str],
                lookup: DnsLookup | None = None) -> DnsReport:
    """Each host's views and problems, against this box's addresses."""
    try:
        box, source = box_addresses(paths)
    except BoxAddressError as e:
        return DnsReport((), "", error=f"this box's own addresses are unknown: {e}")
    lookup = lookup or DnsLookup()
    names = list(dict.fromkeys(h.strip().lower().rstrip(".") for h in hosts))
    return DnsReport(tuple(box), source,
                     tuple(check_host(lookup, h, frozenset(box)) for h in names))


def problem_lines(report: DnsReport) -> list[str]:
    if report.error is not None:
        return [report.error]
    return [p for h in report.hosts for p in h.problems]


def watch_hint(project: str) -> str:
    return (f"Caddy retries the certificate on its own (after 1, 2, 2, 5, 10 minutes, "
            f"...). Watch it: boxmunge tls-log {project}. Once DNS points here, ask for "
            f"it at once: boxmunge certs retry {project}")


@dataclass
class _Pending:
    given: bool
    consulted: bool = False
    checked: bool = False
    not_run: str | None = None    # why the check had nothing to look at


_CURRENT: ContextVar[_Pending | None] = ContextVar("dns_pending", default=None)


@contextmanager
def dns_pending(given: bool) -> Iterator[None]:
    """For the length of one command: whether --dns-pending was given. A
    flag no refusal needed is said to have done nothing."""
    pending = _Pending(given)
    token = _CURRENT.set(pending)
    try:
        yield
    finally:
        _CURRENT.reset(token)
        if given and not pending.consulted:
            why = (pending.not_run or ("every host already points at this box"
                                       if pending.checked else
                                       "the command stopped before the DNS preflight ran"))
            print(f"  {FLAG}: nothing to override: {why}.")


def dns_ready(paths: BoxPaths, project: str, hosts: Any, *, command: str,
              has_dry_run: bool = True) -> bool:
    """The preflight for *command*: True to go ahead (DNS is ready, or
    --dns-pending was given), False when it refused (said on stderr).
    *has_dry_run*: the command's --dry-run runs this check, so the refusal
    names it as the way to check again."""
    pending = _CURRENT.get() or _Pending(False)
    pending.checked = True
    if not isinstance(hosts, list) or not all(isinstance(h, str) and h for h in hosts):
        print(f"ERROR: {command} {project} refused: the release's manifest 'hosts' is not "
              f"a list of hostnames, so its DNS cannot be checked.", file=sys.stderr)
        return False
    if box_uses_local_certs(paths):
        pending.not_run = "this box's certificates come from Caddy's local CA"
        print("  DNS preflight: not run: this box issues every certificate from Caddy's "
              "local CA (local_certs in the Caddyfile).")
        return True
    report = check_hosts(paths, hosts)
    for host in report.hosts:
        if host.skipped:
            print(f"  DNS preflight: {host.host}: {host.skipped}.")
    problems = problem_lines(report)
    if not problems:
        checked = [h.host for h in report.hosts if not h.skipped]
        if checked:
            print(f"  DNS preflight: {', '.join(checked)} point only at this box "
                  f"({', '.join(report.box)}) at every public resolver and authoritative "
                  f"server; CAA allows Let's Encrypt.")
        return True
    if pending.given:
        pending.consulted = True
        print(f"WARNING: {command} {project} goes ahead ({FLAG}), but its certificates "
              f"cannot be issued until DNS is fixed:", file=sys.stderr)
        for line in problems:
            print(f"  {line}", file=sys.stderr)
        print(f"  {watch_hint(project)}", file=sys.stderr)
        return True
    box = ", ".join(report.box) or "unknown"
    print(f"ERROR: {command} {project} refused by the DNS preflight: Let's Encrypt could "
          f"not validate these hosts, so the site would have no valid certificate. This "
          f"box is {box}.", file=sys.stderr)
    for line in problems:
        print(f"  {line}", file=sys.stderr)
    recheck = f" (`{command} {project} --dry-run` checks)" if has_dry_run else ""
    print(f"  Point the A and AAAA records at this box (remove any old AAAA), wait until "
          f"every server returns them{recheck}, then run {command} again. To go ahead "
          f"now and let Caddy retry until DNS is right: {command} {project} {FLAG}",
          file=sys.stderr)
    return False
