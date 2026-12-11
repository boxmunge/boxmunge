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
- it resolves at all, and at every server: once one server has its
  records, a server with none (a secondary not updated yet, a resolver
  holding a cached NXDOMAIN) is a refusal naming it, since Let's Encrypt
  validates from several places and one of them may ask that server;
- its CAA records, if any, let letsencrypt.org issue with http-01 or
  tls-alpn-01 (RFC 8659, RFC 8657); an `accounturi` is warned about.

A host in the manifest's `proxied_hosts` (behind a CDN that proxies it)
resolves to the CDN, so for it the match against this box's addresses is
skipped and said so on every run; everything else is checked.

The check has a time budget: HOST_BUDGET per host and COMMAND_BUDGET in
all; past it the remaining hosts are refused as not checked in time.
`dns: {resolvers: [...]}` in boxmunge.yml replaces the public resolvers.

A server that does not answer is a refusal with that reason, never a pass.
A wildcard host is not checked (its certificate needs a DNS-01 challenge,
which boxmunge does not configure), nor is a name Caddy issues from its own
local CA (localhost, *.localhost, *.local, *.internal, *.home.arpa, a
private or loopback IP address, as certmagic's SubjectIsInternal), nor anything on a box installed with --self-signed-tls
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
from boxmunge.config import ConfigError, load_config
from boxmunge.config_values import dns_problem
from boxmunge.dns_caa import caa_problem, caa_warning
from boxmunge.dns_view import PUBLIC_RESOLVERS, Caa, DnsLookup, View
from boxmunge.paths import BoxPaths

FLAG = "--dns-pending"
LOCAL_CA_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
HOST_BUDGET = 20.0      # seconds of DNS per host
COMMAND_BUDGET = 60.0   # seconds of DNS per command
STAGING_PREFIX = "staging."   # domain_index.STAGING_PREFIX, the staging site's names
REFUSED = "refused by the DNS preflight"   # in the refusal's first line (the TUI looks for it)
PROXIED_NOTE = "proxied (manifest proxied_hosts): address match not checked"


@dataclass(frozen=True)
class HostCheck:
    host: str
    views: tuple[View, ...] = ()
    caa: Caa | None = None
    problems: tuple[str, ...] = ()
    skipped: str | None = None     # why the host was not checked
    proxied: bool = False          # the address match was not checked
    warnings: tuple[str, ...] = ()
    timed_out: bool = False        # the time budget ran out before it was checked

    @property
    def ready(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "ready": self.ready, "problems": list(self.problems),
            "skipped": self.skipped, "proxied": self.proxied, "warnings": list(self.warnings),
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
    timed_out: str | None = None   # "DNS check timed out after ...", when it did

    @property
    def ready(self) -> bool:
        return self.error is None and all(h.ready for h in self.hosts)

    def to_dict(self) -> dict[str, Any]:
        return {"ready": self.ready, "box_addresses": list(self.box),
                "box_addresses_from": self.box_source, "error": self.error,
                "hosts": [h.to_dict() for h in self.hosts]}


def _address_problems(host: str, views: list[View], box: frozenset[str], *,
                      proxied: bool) -> list[str]:
    problems = []
    answered = [v for v in views if v.error is None]
    resolves = any(v.addresses for v in answered)
    for view in views:
        if view.error is not None:
            problems.append(f"{host}: {view.source} gave no answer ({view.error}), so "
                            f"it cannot be shown to point here")
            continue
        if resolves and not view.addresses and view.cname is None:
            problems.append(f"{host}: {view.source} has no A or AAAA record for it yet "
                            f"(not updated, or a cached NXDOMAIN)")
        elsewhere = [] if proxied else sorted(view.addresses - box)
        if elsewhere:
            kinds = " and ".join(sorted({"AAAA" if ":" in a else "A" for a in elsewhere}))
            problems.append(f"{host}: {view.source} returns {kinds} "
                            f"{', '.join(elsewhere)}, which is not this box")
    if answered and not resolves:
        problems.append(f"{host}: does not resolve (no A or AAAA record at any server)")
    return problems


def local_ca(host: str) -> bool:
    """Whether Caddy issues *host* from its own local CA (no ACME, no public
    DNS), as certmagic's SubjectIsInternal: localhost, the names under
    LOCAL_CA_SUFFIXES, and loopback, private and link-local IP addresses (a
    public IP address goes to ACME)."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host == "localhost" or host.endswith(LOCAL_CA_SUFFIXES)
    return address.is_loopback or address.is_private or address.is_link_local


def local_ca_host(paths: BoxPaths, host: str) -> bool:
    """Whether *host*'s certificate comes from Caddy's local CA on this box
    (local_ca, or a box installed with --self-signed-tls): no client trusts
    it, by design, so it is neither retried nor alerted."""
    return local_ca(host) or box_uses_local_certs(paths)


def project_proxied(paths: BoxPaths, project: str) -> frozenset[str]:
    """The live manifest's `proxied_hosts` and their `staging.` names.
    ManifestError when the manifest cannot be read."""
    from boxmunge.manifest import load_manifest
    proxied = load_manifest(paths.project_manifest(project)).get("proxied_hosts", [])
    names = {_name(h) for h in proxied if isinstance(h, str)} if isinstance(proxied, list) else set()
    return frozenset(names | {STAGING_PREFIX + h for h in names})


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


def check_host(lookup: DnsLookup, host: str, box: frozenset[str], *,
               proxied: bool = False) -> HostCheck:
    if "*" in host:
        return HostCheck(host, skipped="a wildcard host needs a DNS-01 challenge, which "
                                       "boxmunge does not configure; not checked")
    if local_ca(host):
        return HostCheck(host, skipped="Caddy issues it from its own local CA, without "
                                       "public DNS; not checked")
    views = lookup.public_views(host) + lookup.authoritative_views(host)
    caa = lookup.caa(host)
    if lookup.ran_out:
        return HostCheck(host, tuple(views), caa, (f"{host}: not checked in time",),
                         proxied=proxied, timed_out=True)
    problems = _address_problems(host, views, box, proxied=proxied)
    wrong_caa = caa_problem(host, caa)
    if wrong_caa is not None:
        problems.append(wrong_caa)
    warning = caa_warning(host, caa)
    return HostCheck(host, tuple(views), caa, tuple(problems), proxied=proxied,
                     warnings=() if warning is None else (warning,))


def resolvers(paths: BoxPaths) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """`dns.resolvers` in boxmunge.yml, each address a resolver of its own,
    or PUBLIC_RESOLVERS. ConfigError when the setting is wrong."""
    config = load_config(paths)
    if "dns" not in config:
        return PUBLIC_RESOLVERS
    problem = dns_problem(config["dns"])
    if problem is not None:
        raise ConfigError(f"'dns' in {paths.config_file} must be {problem}")
    configured = config["dns"]["resolvers"]
    private = [a for a in configured if ipaddress.ip_address(a).is_private]
    if private:
        print(f"WARNING: dns.resolvers lists the private address(es) {', '.join(private)}: "
              f"the DNS preflight now sees that resolver's view, which may not be the "
              f"public one Let's Encrypt sees", file=sys.stderr)
    return tuple((address, (address,)) for address in configured)


def check_hosts(paths: BoxPaths, hosts: list[str], lookup: DnsLookup | None = None, *,
                proxied: frozenset[str] = frozenset()) -> DnsReport:
    """Each host's views and problems, against this box's addresses; a host
    in *proxied* skips the address match. HOST_BUDGET per host, and
    COMMAND_BUDGET in all."""
    try:
        box, source = box_addresses(paths)
        lookup = lookup or DnsLookup(resolvers=resolvers(paths))
    except (BoxAddressError, ConfigError) as e:
        return DnsReport((), "", error=f"this box's own addresses or resolvers are "
                                       f"unknown: {e}")
    names = list(dict.fromkeys(_name(h) for h in hosts))
    proxied = frozenset(_name(h) for h in proxied)
    command_deadline = lookup.clock() + COMMAND_BUDGET
    checks = []
    budget = None    # the budget that ran out first
    for host in names:
        host_deadline = lookup.clock() + HOST_BUDGET
        lookup.deadline = min(command_deadline, host_deadline)
        lookup.budget = (f"{HOST_BUDGET:g}s for {host}" if host_deadline <= command_deadline
                         else f"{COMMAND_BUDGET:g}s for all hosts")
        checks.append(check_host(lookup, host, frozenset(box), proxied=host in proxied))
        if checks[-1].timed_out and budget is None:
            budget = lookup.budget
    timed_out = None
    if budget is not None:
        slow = ", ".join(sorted(lookup.timed_out)) or "every server was slow"
        timed_out = f"DNS check timed out after {budget}: {slow}"
    return DnsReport(tuple(box), source, tuple(checks), timed_out=timed_out)


def _name(host: str) -> str:
    return host.strip().lower().rstrip(".")


def problem_lines(report: DnsReport) -> list[str]:
    """One line per problem; a run out of time is one headline, then the
    hosts checked in time."""
    if report.error is not None:
        return [report.error]
    head = [report.timed_out] if report.timed_out is not None else []
    return head + [p for h in report.hosts if not h.timed_out for p in h.problems]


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
    skip: str | None = None       # why this command needs no check (not_needed)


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


@contextmanager
def not_needed(why: str) -> Iterator[None]:
    """For the length of one command that changes no host (the nightly
    rebuild of an installed release): the preflight is not run, and says
    `why`, so a resolver blip cannot fail it."""
    token = _CURRENT.set(_Pending(False, skip=why))
    try:
        yield
    finally:
        _CURRENT.reset(token)


def release_ready(paths: BoxPaths, project: str, manifest: dict[str, Any], *,
                  command: str, staging: bool = False) -> bool:
    """dns_ready over a release manifest's `hosts` and `proxied_hosts`
    (*staging*: their `staging.` names, a proxied host's staging name
    proxied too), after refusing any host the platform holds
    (reserved_hosts: the UI sign-in host, a plugin's UI host)."""
    from boxmunge.reserved_hosts import refusal, release_hosts
    reserved = refusal(paths, project, release_hosts(manifest, staging=staging))
    if reserved is not None:
        # Before any skip: --dns-pending and local certificates waive DNS, not this.
        print(f"ERROR: {command} {project} refused: {reserved}.", file=sys.stderr)
        return False
    hosts, proxied = manifest.get("hosts"), manifest.get("proxied_hosts", [])
    if staging and isinstance(hosts, list) and isinstance(proxied, list):
        hosts = [STAGING_PREFIX + h for h in hosts if isinstance(h, str)]
        proxied = [STAGING_PREFIX + h for h in proxied if isinstance(h, str)]
    return dns_ready(paths, project, hosts, command=command, proxied=proxied)


def dns_ready(paths: BoxPaths, project: str, hosts: Any, *, command: str,
              proxied: Any = None, has_dry_run: bool = True) -> bool:
    """The preflight for *command*: True to go ahead (DNS is ready, or
    --dns-pending was given), False when it refused (said on stderr).
    *has_dry_run*: the command's --dry-run runs this check, so the refusal
    names it as the way to check again."""
    pending = _CURRENT.get() or _Pending(False)
    pending.checked = True
    proxied = [] if proxied is None else proxied
    for field, value in (("hosts", hosts), ("proxied_hosts", proxied)):
        if not isinstance(value, list) or not all(isinstance(h, str) and h for h in value):
            print(f"ERROR: {command} {project} refused: the release's manifest '{field}' is "
                  f"not a list of hostnames, so its DNS cannot be checked.", file=sys.stderr)
            return False
    if pending.skip is not None:
        print(f"  DNS preflight: not run: {pending.skip}.")
        return True
    if box_uses_local_certs(paths):
        pending.not_run = "this box's certificates come from Caddy's local CA"
        print("  DNS preflight: not run: this box issues every certificate from Caddy's "
              "local CA (local_certs in the Caddyfile).")
        return True
    report = check_hosts(paths, hosts, proxied=frozenset(proxied))
    for host in report.hosts:
        if host.skipped:
            print(f"  DNS preflight: {host.host}: {host.skipped}.")
        if host.proxied:
            print(f"  DNS preflight: {host.host}: {PROXIED_NOTE}.")
        for warning in host.warnings:
            print(f"WARNING: {warning}", file=sys.stderr)
    problems = problem_lines(report)
    if not problems:
        direct = [h.host for h in report.hosts if not h.skipped and not h.proxied]
        if direct:
            print(f"  DNS preflight: {', '.join(direct)} point only at this box "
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
    if report.timed_out is not None:
        print(f"ERROR: {command} {project} {REFUSED}: {report.timed_out}.",
              file=sys.stderr)
        for line in problems[1:]:
            print(f"  {line}", file=sys.stderr)
        print(f"  Slow or blocked resolvers: name ones this box can reach as dns.resolvers "
              f"in boxmunge.yml, or go ahead with {command} {project} {FLAG}",
              file=sys.stderr)
        return False
    print(f"ERROR: {command} {project} {REFUSED}: Let's Encrypt could "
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
