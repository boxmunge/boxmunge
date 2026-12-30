# SPDX-License-Identifier: Apache-2.0
"""What the identity health check asks the box for, replaced: no Docker, Caddy, DNS or root."""
from __future__ import annotations

from boxmunge.cert_probe import CertProbe, VALID
from boxmunge.dns_preflight import DnsReport
from boxmunge.health_checks.identity_witness import Look
from boxmunge.identity import host_paths, realms
from boxmunge.identity.backup_state import empty_state

DIGEST = "sha256:" + "c" * 64
VERSION = "0.1.0"   # what fake_idp reports


def service(**over) -> dict:
    return {"active": True, "starting": False, "stopping": False, "enabled": True, "digest": DIGEST, "version": VERSION,
            "containers": {n: f"ghcr.io/boxmunge/niobiumm@{DIGEST}" for n in host_paths.CONTAINERS},
            "states": {n: "running" for n in host_paths.CONTAINERS}, "heal_tries": 0,
            "maintenance": False, "left_stopped": None} | over


def ship(exported_at: str, **over) -> dict:
    return {**empty_state(), "last_export_at": exported_at, "skipped_since": None} | over


def adapted(*sites: tuple[list[str], list[str]]) -> dict:
    """Caddy's adapted config shape: per site, a route matching its hosts whose handlers name route ids."""
    return {"apps": {"http": {"servers": {"srv0": {"routes": [
        {"match": [{"host": hosts}], "handle": [{"handler": "subroute", "routes": [
            {"handle": [{"handler": "reverse_proxy", "rewrite": {"uri": f"/gate/check?route={rid}"}}]}
            for rid in rids]}]} for hosts, rids in sites]}}}}}


def gated_everywhere(paths, names):
    """Adapted config gating every deployed gated route on its hosts."""
    data = realms.load(paths)
    return adapted(*[(m["deployed"]["hosts"], [g["route_id"] for g in m["deployed"]["gated"]])
                     for e in data["realms"].values() for m in e["members"].values() if m["deployed"]])


def valid_cert(host):
    return CertProbe(host, VALID, "ok", days_left=60)


def clean_dns(paths, hosts):
    return DnsReport((), "test")


def install(monkeypatch, check, exported_at: str, **kw) -> dict:
    """Patch the check's box probes; `kw` replaces any of service, ship, adapt, cert, dns, witness."""
    got = {"service": service(), "ship": ship(exported_at), "adapt": gated_everywhere,
           "cert": valid_cert, "dns": clean_dns, "witness": lambda paths, live: Look()} | kw
    monkeypatch.setattr(check, "_service_state", lambda paths: got["service"])
    monkeypatch.setattr(check, "_ship_state", lambda paths: got["ship"])
    monkeypatch.setattr(check, "_adapt", got["adapt"])
    monkeypatch.setattr(check, "_witness", got["witness"])
    monkeypatch.setattr(check, "_probe_cert", got["cert"])
    monkeypatch.setattr(check, "_check_dns", got["dns"])
    return got
