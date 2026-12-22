# SPDX-License-Identifier: Apache-2.0
"""Health check: is Caddy attached to the networks the dashboard needs?

Once the UI is set up, Caddy reaches the gate on boxmunge-gate-ingress and
each plugin UI on its own ingress network. A Caddy recreated from a
caddy/compose.yml without them answers 502 for the dashboard while every
other row looks fine. Error when one is missing (a project's sites are not
affected, so it does not roll back a release: probation weighs errors).
Root's health tick reattaches Caddy itself (caddy_ingress_heal); this row says
so, and asks the owner to look only once root has given up."""
from __future__ import annotations

import os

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
        what = f"Caddy is not attached to {', '.join(missing)}, so the dashboard answers 502."
        if os.geteuid() != 0:   # root's record supplies this row for everyone else
            return HealthCheck(NAME, "error", f"{what} Root's health check reattaches it every 5 minutes.")
        from boxmunge import caddy_ingress_heal as heal
        if heal.gave_up(paths):
            return HealthCheck(NAME, "error", f"{what} Root's health check tried {heal.failures(paths)} times and "
                               "stopped; its log says why. Check that Caddy is running and its network exists, "
                               "then run plugin heal as the supervisor.")
        return HealthCheck(NAME, "error", f"{what} Root's health check reattaches it every 5 minutes "
                           f"({heal.failures(paths)} of {heal.MAX_TRIES} tries failed so far).")
    return HealthCheck(NAME, "ok", "Caddy is attached to the dashboard's networks")
