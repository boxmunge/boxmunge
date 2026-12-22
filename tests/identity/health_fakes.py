# SPDX-License-Identifier: Apache-2.0
"""What the identity health check asks the box for, replaced: no Docker, Caddy, DNS or root."""
from __future__ import annotations

from boxmunge.cert_probe import CertProbe, VALID
from boxmunge.dns_preflight import DnsReport
from boxmunge.identity import host_paths, realms
from boxmunge.identity.backup import empty_state

DIGEST = "sha256:" + "c" * 64
VERSION = "0.1.0"   # what fake_idp reports


def service(**over) -> dict:
    return {"enabled": True, "active": True, "pinned": {"digest": DIGEST, "version": VERSION},
            "containers": {n: f"ghcr.io/boxmunge/tungstenn-ng@{DIGEST}" for n in host_paths.CONTAINERS}} | over


def ship(exported_at: str, **over) -> dict:
    return {**empty_state(), "last_export_at": exported_at, "skipped_since": None} | over


def gated_everywhere(paths, names):
    """Adapted config naming every deployed gated route."""
    data = realms.load(paths)
    return {"routes": [f"/gate/check?route={g['route_id']}" for e in data["realms"].values()
                       for m in e["members"].values() if m["deployed"] for g in m["deployed"]["gated"]]}


def valid_cert(host):
    return CertProbe(host, VALID, "ok", days_left=60)


def clean_dns(paths, hosts):
    return DnsReport((), "test")


def install(monkeypatch, check, exported_at: str, **kw) -> dict:
    """Patch the check's box probes; `kw` replaces any of service, ship, adapt, cert, dns."""
    got = {"service": service(), "ship": ship(exported_at), "adapt": gated_everywhere,
           "cert": valid_cert, "dns": clean_dns} | kw
    monkeypatch.setattr(check, "_service_state", lambda paths: got["service"])
    monkeypatch.setattr(check, "_ship_state", lambda paths: got["ship"])
    monkeypatch.setattr(check, "_adapt", got["adapt"])
    monkeypatch.setattr(check, "_probe_cert", got["cert"])
    monkeypatch.setattr(check, "_check_dns", got["dns"])
    return got
