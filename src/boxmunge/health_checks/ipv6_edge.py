# SPDX-License-Identifier: Apache-2.0
"""Health check: do IPv6 visitors reach Caddy, as themselves?

Only on a box with a public IPv6 address: anywhere else the row is ok and
nothing is probed. There, Caddy must be on boxmunge-edge (edge_network)
with an IPv6 address there, at the top gw_priority, with Docker's ip6tables
on, so Docker forwards IPv6 visitors to it with their own address; and
something must answer on [::1]:443 (docker-proxy's [::] listener). Without
the first, every IPv6 visitor reaches Caddy as one internal address:
CrowdSec cannot ban them apart, the gate's sign-in limit is shared, apps
see one client. Without the second, IPv6 visitors get nothing.

A gap matters only for a site whose AAAA record points here, so only then
does it warn; the records are looked up (bounded) only when there is a gap.
Warns, never errors.
"""
from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from boxmunge.commands.health_cmd import HealthCheck
from boxmunge.docker_run import docker_env
from boxmunge.edge_network import DAEMON_JSON, EDGE_NETWORK

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

NAME = "ipv6-edge"
DNS_BUDGET = 15.0
PROBE_TIMEOUT = 5.0
# A first sentence the dashboard can show as it is (no command, path or name).
SUMMARY = "Visitors who use IPv6 are not handled properly on this box."
DOC = 'OPERATIONS.md, "IPv6 and HTTP/3"'
UP = ("docker compose -f /opt/boxmunge/caddy/compose.yml "
      "-f /opt/boxmunge/caddy/compose.override.yml up -d --force-recreate")


class _Unknown(Exception):
    """A probe could not tell."""


def public_ipv6(paths: BoxPaths) -> list[str]:
    """This box's public IPv6 addresses, as the DNS preflight sees them."""
    from boxmunge.box_addresses import BoxAddressError, box_addresses
    try:
        found, _ = box_addresses(paths)
    except BoxAddressError:
        return []
    return [a for a in found if ipaddress.ip_address(a).version == 6]


def caddy_networks() -> dict[str, Any]:
    try:
        result = subprocess.run(
            ["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}",
             "boxmunge-caddy"], capture_output=True, text=True, check=False, timeout=10,
            env=docker_env())
    except FileNotFoundError as e:
        raise _Unknown("the docker CLI is not installed") from e
    if result.returncode != 0:
        raise _Unknown(f"`docker inspect boxmunge-caddy` failed: "
                       f"{result.stderr.strip()[:300] or result.returncode}")
    networks = json.loads(result.stdout or "null")
    if not isinstance(networks, dict):
        raise _Unknown("`docker inspect boxmunge-caddy` gave no networks")
    return networks


def daemon_doc(path: Path = Path(DAEMON_JSON)) -> dict[str, Any]:
    from boxmunge.userns.daemon_config import DaemonConfigError, parse_daemon_json
    try:
        return parse_daemon_json(path.read_bytes())
    except FileNotFoundError:
        return {}
    except (OSError, DaemonConfigError) as e:
        raise _Unknown(f"{path} cannot be read: {e}") from e


def has_default_route6() -> bool:
    """Whether the kernel has an IPv6 default route."""
    try:
        result = subprocess.run(["ip", "-6", "-j", "route", "show", "default"],
                                capture_output=True, text=True, check=False, timeout=10)
    except FileNotFoundError as e:
        raise _Unknown("`ip` (iproute2) is not installed") from e
    if result.returncode != 0:
        raise _Unknown(f"`ip -6 route show default` failed: {result.stderr.strip()[:300]}")
    routes = json.loads(result.stdout or "[]")
    return isinstance(routes, list) and len(routes) > 0


def loopback_answers() -> bool:
    try:
        with socket.create_connection(("::1", 443), timeout=PROBE_TIMEOUT):
            return True
    except OSError:
        return False


def edge_problems(networks: dict[str, Any], daemon: dict[str, Any],
                  answers: Any = None) -> list[str]:
    """What keeps IPv6 visitors from reaching Caddy as themselves."""
    from boxmunge.userns.daemon_config import ipv6_nat_blocker, userland_proxy_off
    problems = []
    edge = networks.get(EDGE_NETWORK)
    if not isinstance(edge, dict):
        problems.append(f"Caddy is not on the {EDGE_NETWORK} network, so every IPv6 visitor "
                        f"reaches it as one internal address (run install.sh again: it "
                        f"recreates Caddy on that network)")
    elif not edge.get("GlobalIPv6Address"):
        problems.append(f"Caddy's {EDGE_NETWORK} network has no IPv6, so every IPv6 visitor "
                        f"reaches it as one internal address (give it IPv6: {DOC})")
    else:
        top = max((n.get("GwPriority") or 0 for n in networks.values() if isinstance(n, dict)),
                  default=0)
        if (edge.get("GwPriority") or 0) < top:
            problems.append(f"another network outranks {EDGE_NETWORK} as Caddy's gateway, so "
                            f"its published ports may not land on {EDGE_NETWORK} (run "
                            f"install.sh again)")
    blocker = ipv6_nat_blocker(daemon)
    if blocker:
        problems.append(f"{blocker} (remove it from {DAEMON_JSON} at a quiet time: restarting "
                        f"Docker restarts every container)")
    if not userland_proxy_off(daemon) and not (answers or loopback_answers)():
        problems.append(f"nothing answers on [::1]:443, so IPv6 visitors may get no answer "
                        f"(recreating Caddy needs root, the supervisor's shell: {UP})")
    return problems


def aaaa_here(paths: BoxPaths, here: list[str]) -> tuple[list[str], str | None]:
    """(this box's site hosts whose AAAA records point at one of *here*,
    why some could not be looked up or None)."""
    from boxmunge.dns_preflight import resolvers
    from boxmunge.dns_view import DnsLookup
    from boxmunge.domain_index import collect
    mine = {str(ipaddress.ip_address(a)) for a in here}
    hosts = sorted({d.name for p in collect(paths) for d in p.domains if not d.wildcard})
    lookup = DnsLookup(resolvers=resolvers(paths), deadline=time.monotonic() + DNS_BUDGET,
                       budget=f"{DNS_BUDGET:g}s")
    pointing, failed = [], None
    for host in hosts:
        try:
            views = lookup.public_views(host)
        except Exception as e:  # noqa: BLE001 -- OutOfTime and any lookup error alike
            failed = str(e)
            break
        found = {str(ipaddress.ip_address(a)) for v in views for a in v.addresses}
        if found & mine:
            pointing.append(host)
        failed = failed or next((v.error for v in views if v.error), None)
    return pointing, failed


def check_ipv6_edge(paths: BoxPaths) -> HealthCheck:
    here = public_ipv6(paths)
    if not here:
        return HealthCheck(NAME, "ok", "this box has no public IPv6 address")
    try:
        routed = has_default_route6()
        problems = edge_problems(caddy_networks(), daemon_doc())
    except _Unknown as e:
        return HealthCheck(NAME, "warn", f"the IPv6 path to Caddy could not be checked: {e}")
    if not routed:
        return HealthCheck(NAME, "warn", (
            "This box has a public IPv6 address but no IPv6 default route, so it cannot "
            "reach or answer the IPv6 internet. A route learned from router advertisements "
            "lapses when they are ignored. Where the kernel handles them (`sysctl "
            "net.ipv6.conf.<interface>.accept_ra` reads 1 or 2), it must be 2 on a box that "
            "forwards IPv6; install.sh sets that. Where systemd-networkd or NetworkManager handles "
            "them, accept_ra stays 0 and is not the cause: look at that service's IPv6 settings for "
            "the interface (see OPERATIONS.md, \"IPv6 and HTTP/3\")"))
    if not problems:
        return HealthCheck(NAME, "ok", "IPv6 visitors reach Caddy with their own address")
    gap = "; ".join(problems)
    try:
        pointing, failed = aaaa_here(paths, here)
    except Exception as e:  # noqa: BLE001 -- the gap is real whatever the lookup did
        pointing, failed = [], str(e)
    if pointing:
        return HealthCheck(NAME, "warn", f"{SUMMARY} AAAA records for {', '.join(pointing)} "
                                         f"point at this box, but {gap}")
    if failed:
        return HealthCheck(NAME, "warn", f"{SUMMARY} {gap}; whether any site's AAAA record "
                                         f"points here could not be checked ({failed})")
    return HealthCheck(NAME, "ok", f"no site's AAAA record points here, so no visitor is "
                                   f"affected, but {gap}")
