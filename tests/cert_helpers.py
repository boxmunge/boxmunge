# SPDX-License-Identifier: Apache-2.0
"""Shared set-up for the certificate tests: a deployed project with a live
site, and a scripted certificate probe."""
from __future__ import annotations

from collections.abc import Iterable

from boxmunge import cert_probe
from boxmunge.cert_probe import CertProbe
from tests.test_domain_index import deploy


def live(paths, name: str, hosts: list[str]) -> None:
    """*name* deployed with *hosts* and its production site file in place."""
    deploy(paths, name, hosts)
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.project_caddy_site(name).write_text(f"{' '.join(hosts)} {{\n}}\n")


def valid(host: str) -> CertProbe:
    return CertProbe(host, cert_probe.VALID, "trusted certificate", "R11 (Let's Encrypt)",
                     "2027-03-01T12:00:00Z", 90)


def missing(host: str) -> CertProbe:
    return CertProbe(host, cert_probe.MISSING, "Caddy has no certificate for this name yet")


def probes(monkeypatch, failing: Iterable[str]) -> set[str]:
    """Probe *failing* hosts as missing, every other as valid; returns the
    mutable set, so a test can make a host valid later."""
    hosts = set(failing)
    monkeypatch.setattr(cert_probe, "probe_host",
                        lambda h: missing(h) if h in hosts else valid(h))
    return hosts


TLS_ERROR = ('{"level":"error","ts":%d,"logger":"tls.obtain","msg":"could not get certificate '
             'from issuer","identifier":"%s","issuer":"acme-v02.api.letsencrypt.org-directory",'
             '"error":"HTTP 400 urn:ietf:params:acme:error:connection: 198.51.100.7: Fetching '
             'http://%s/.well-known/acme-challenge/x: 404"}')
TLS_OBTAINED = ('{"level":"info","ts":%d,"logger":"tls.obtain","msg":"certificate obtained '
                'successfully","identifier":"%s","issuer":"acme-v02.api.letsencrypt.org-directory"}')
