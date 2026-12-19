# SPDX-License-Identifier: Apache-2.0
"""Packets the box's firewall dropped, for the dashboard's shield.

Reading nftables' counters takes CAP_NET_ADMIN, which the API worker does not
have. So root's five-minute health tick (check-all) reads them (nft: `nft -j
-t list ruleset`; policy: `iptables-save -c`, `ip6tables-save -c`) and keeps
24 hours of five-minute points in a record (record: root's, in state/), which
the worker's shield watcher reads.

Two sources, kept apart: `ufw` (UFW's own chains: invalid packets, deny and
limit rules; plus its default deny, the INPUT and FORWARD chains' DROP
policy) and `crowdsec` (the tables bootstrap/crowdsec-firewall.sh loads,
which drop the addresses CrowdSec bans). Counts only: no rule, address or set
element leaves root.
"""
from __future__ import annotations

SOURCES = ("ufw", "crowdsec")

# The reasons plugins see. Stable: a dashboard may match on them.
NO_UFW = "UFW not active"
NO_BOUNCER_TABLES = "CrowdSec firewall tables not loaded"
NOT_RECORDED = "firewall counters not recorded yet"
UNTRUSTED = "firewall record not trusted"
FUTURE = "firewall record dated in the future"
STALE = "firewall record stale"
