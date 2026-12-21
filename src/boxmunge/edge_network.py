# SPDX-License-Identifier: Apache-2.0
"""Caddy's edge network: the names bootstrap/caddy-edge.sh creates it with.

boxmunge-edge is a bridge only Caddy joins, at the top gw_priority
(caddy/compose.yml), so Docker programs Caddy's published ports there. Where
the host has IPv6 and Docker's ip6tables is on, it is dual-stack on a fixed
ULA /64 and Docker DNATs IPv6 visitors to Caddy with their own address, as
it does IPv4 ones. Keep these in step with bootstrap/caddy-edge.sh.
"""
from __future__ import annotations

EDGE_NETWORK = "boxmunge-edge"
EDGE_SUBNET6 = "fd62:6d65:6467::/64"
EDGE_LABEL = "com.boxmunge.network=edge"
GW_PRIORITY = 100
DAEMON_JSON = "/etc/docker/daemon.json"
