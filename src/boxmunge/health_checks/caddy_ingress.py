# SPDX-License-Identifier: Apache-2.0
"""Health check: is Caddy attached to the networks the dashboard needs?

Once the UI is set up, Caddy reaches the gate on boxmunge-gate-ingress and
each plugin UI on its own ingress network. A Caddy recreated from a
caddy/compose.yml without them answers 502 for the dashboard while every
other row looks fine. Error when one is missing (a project's sites are not
affected, so it does not roll back a release: probation weighs errors, and a
re-run of install.sh is the remedy it already knows)."""
from __future__ import annotations

from boxmunge.commands.health_cmd import HealthCheck

NAME = "caddy-ingress"


def check_caddy_ingress(paths) -> HealthCheck:
    from boxmunge.health_checks.ipv6_edge import _Unknown, caddy_networks
    from boxmunge.plugin_host import desired_networks
    wanted = desired_networks(paths)
    if not wanted:
        return HealthCheck(NAME, "skip", "UI is not set up")
    try:
        attached = caddy_networks()
    except _Unknown as e:
        return HealthCheck(NAME, "error", f"Caddy's networks could not be read: {e}")
    missing = [n for n in wanted if n not in attached]
    if missing:
        return HealthCheck(NAME, "error",
                           f"Caddy is not attached to {', '.join(missing)}, so the dashboard answers 502. "
                           "Reattaching needs root: as the supervisor run `sudo boxmunge-server plugin heal`.")
    return HealthCheck(NAME, "ok", "Caddy is attached to the dashboard's networks")
