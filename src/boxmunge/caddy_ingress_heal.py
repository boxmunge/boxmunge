# SPDX-License-Identifier: Apache-2.0
"""Root's health tick reattaches Caddy to the dashboard's ingress networks.

A Caddy recreated from a caddy/compose.yml that lacks the gate and plugin
ingress networks answers 502 for the dashboard. When the UI's sites are
written and Caddy misses a network it needs, each tick puts the networks back
into compose.yml and connects the missing ones (what `plugin heal` does for
ingress), a few times (heal_tries). Then the caddy-ingress row gives up with a
plain message. Run as root."""
from __future__ import annotations

from boxmunge.heal_tries import MAX_TRIES, Tries
from boxmunge.log import log_warning

TRIES = Tries("caddy-ingress-heal.json", "Caddy ingress heal record")
failures, gave_up = TRIES.failures, TRIES.gave_up


def heal(paths) -> None:
    import yaml

    from boxmunge import plugin_host, ui_sites
    from boxmunge.docker import caddy_config_lock
    from boxmunge.health_checks.ipv6_edge import _Unknown, caddy_networks
    from boxmunge.state import StateError
    if not ui_sites.written(paths):
        return
    count = failures(paths)
    try:
        with caddy_config_lock(paths.state):
            wanted = plugin_host.desired_networks(paths)
            try:
                attached = caddy_networks()
            except _Unknown:
                return  # Caddy is not running: the caddy-ingress row reports it
            missing = [n for n in wanted if n not in attached]
            if not missing:
                if count:
                    TRIES.record(paths, 0)  # fixed (here or by hand): the next fault gets fresh tries
                return
            if count >= MAX_TRIES:
                return  # gave up this release; the caddy-ingress row says so
            plugin_host._persist_ingress_networks(paths, wanted)  # a recreate keeps them
            for network in missing:
                plugin_host.docker("network", "connect", network, "boxmunge-caddy")
    except (OSError, ValueError, StateError, yaml.YAMLError) as exc:
        TRIES.record(paths, count + 1)
        log_warning("caddy-ingress-heal", f"Reattaching Caddy {count + 1} of {MAX_TRIES} failed: {exc}", paths)
        return
    TRIES.record(paths, 0)
