# SPDX-License-Identifier: Apache-2.0
"""CrowdSec never bans the box itself: the edge network's IPv6 gateway and
the box's own public addresses.

CrowdSec's default whitelist covers loopback and the private IPv4 ranges, so
the box's own traffic over IPv4 (a loopback or hairpin probe, which Caddy sees
from the Docker gateway) is never banned. IPv6 has no equivalent: `[::1]`
reaches Caddy as the edge network's ULA gateway, and the box's own IPv6
address as itself, and either could be banned with a scanner's User-Agent
the box sent itself (a health probe, an app calling its own site). A parser
whitelist like the operator's (crowdsec_policy), boxmunge-owned and always
written. The ULA /64 is not whitelisted, only its gateway: Caddy and the
visitors never appear as ULA addresses.
"""
from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

from boxmunge.box_addresses import BoxAddressError, box_addresses
from boxmunge.edge_network import EDGE_SUBNET6

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

EDGE_GATEWAY6 = str(next(ipaddress.ip_network(EDGE_SUBNET6).hosts()))


def self_addresses(paths: BoxPaths) -> list[str]:
    """The addresses that are this box: the edge gateway, then its own public
    ones. A box that cannot tell its public addresses (behind NAT with no
    `public_addresses`) keeps only the gateway; the DNS preflight names that
    setting where it matters."""
    try:
        own, _ = box_addresses(paths)
    except BoxAddressError:
        own = []
    return list(dict.fromkeys([EDGE_GATEWAY6, *own]))


def self_allowlist_text(paths: BoxPaths) -> str:
    items = "\n".join(f'    - "{a}"' for a in self_addresses(paths))
    return ("# Managed by boxmunge (crowdsec_self); rewritten by _crowdsec-apply.\n"
            "name: boxmunge/self-allowlist\n"
            'description: "Never ban this box\'s own traffic: the edge network gateway and its own addresses"\n'
            "whitelist:\n"
            '  reason: "boxmunge: the box itself"\n'
            "  ip:\n" + items + "\n")
