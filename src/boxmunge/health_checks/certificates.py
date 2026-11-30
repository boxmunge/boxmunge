# SPDX-License-Identifier: Apache-2.0
"""Health check: does every production host have a valid certificate, as
a client sees it from outside the container (cert_probe), with more than
cert_watch.EXPIRY_WARN_DAYS left?

Read-only: the five-minute tick (cert_watch) keeps since when each host
has failed, and alerts; this row reads that record for the "since". A host
failing for longer than cert_watch.GRACE warns, naming it and the commands
that show and fix it; one failing for less (a promote a minute ago) is
reported as pending. A certificate close to expiry warns: its renewal is
failing. Never an error: one project's certificate is no reason to roll
back a platform upgrade in probation.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge import cert_probe
from boxmunge.cert_watch import (
    EXPIRY_WARN_DAYS, GRACE, expiring, failing_hosts, production_hosts, read_watch,
)
from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.dns_preflight import box_uses_local_certs
from boxmunge.state import StateError

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "certificates"


def check_certificates(paths: BoxPaths) -> HealthCheck:
    now = datetime.now(timezone.utc)
    try:
        state = read_watch(paths)
    except StateError as e:
        return HealthCheck(NAME, "warn", f"the certificate watch's record cannot be read "
                                         f"({e}); the next health tick replaces it")
    if box_uses_local_certs(paths):
        return HealthCheck(NAME, "ok", "not watched: this box issues every certificate from "
                                       "Caddy's local CA (local_certs)")
    hosts = production_hosts(paths)
    if not hosts:
        return HealthCheck(NAME, "ok", "no production host gets a Let's Encrypt certificate")
    probed = [(h, p, cert_probe.probe_host(h)) for h, p in hosts]
    failing = failing_hosts(paths, state, now, probed)
    soon = [f"{h} ({p}): {probe.detail}" for h, p, probe in expiring(probed)]
    overdue = [f for f in failing if now - f.since >= GRACE]
    parts = [f"{f.host} ({f.project}): {f.probe.detail}, for "
             f"{int((now - f.since).total_seconds() // 60)} min" for f in failing]
    advice = ("`tls-log <project>` shows why; once DNS points here, `certs retry "
              "<project>`")
    if overdue or soon:
        expiry = (f"expiring within {EXPIRY_WARN_DAYS} days (renewal failing): "
                  + "; ".join(soon) + ". " if soon else "")
        return HealthCheck(NAME, "warn", expiry + "; ".join(parts) + f". {advice}"
                           if parts else expiry + advice)
    if failing:
        return HealthCheck(NAME, "ok", "pending (within the first "
                           f"{int(GRACE.total_seconds() // 60)} min): " + "; ".join(parts))
    return HealthCheck(NAME, "ok", f"{len(hosts)} production host(s) serve a valid "
                                   f"certificate")
