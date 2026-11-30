# SPDX-License-Identifier: Apache-2.0
"""Health check: does every production host have a valid certificate, as
a client sees it from outside the container (cert_probe)?

Read-only: the five-minute tick (cert_watch) keeps since when each host
has failed, and alerts; this row reads that record for the "since". A host
failing for longer than cert_watch.GRACE warns, naming it and the commands
that show and fix it; one failing for less (a promote a minute ago) is
reported as pending. Never an error: one project's certificate is no
reason to roll back a platform upgrade in probation.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge.cert_watch import GRACE, failing_hosts, production_hosts, read_watch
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
    failing = failing_hosts(paths, state, now)
    if not failing:
        return HealthCheck(NAME, "ok", f"{len(hosts)} production host(s) serve a valid "
                                       f"certificate")
    overdue = [f for f in failing if now - f.since >= GRACE]
    parts = [f"{f.host} ({f.project}): {f.probe.detail}, for "
             f"{int((now - f.since).total_seconds() // 60)} min" for f in failing]
    projects = sorted({f.project for f in failing})
    advice = (f"`tls-log <project>` shows why; once DNS points here, `certs retry "
              f"<project>` ({', '.join(projects)})")
    if overdue:
        return HealthCheck(NAME, "warn", "; ".join(parts) + f". {advice}")
    return HealthCheck(NAME, "ok", "pending (within the first "
                       f"{int(GRACE.total_seconds() // 60)} min): " + "; ".join(parts))
