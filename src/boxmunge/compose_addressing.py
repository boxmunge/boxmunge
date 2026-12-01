# SPDX-License-Identifier: Apache-2.0
"""Network addressing and service names in a user compose file (0.12).

A project's networks take their addresses from Docker's own pools and the
bridge's defaults. A declared subnet takes the host's own route to that
range, wherever it is; driver_opts change how the bridge reaches the host's
networks; a top-level network keyed boxmunge-proxy is merged, in the model
the project runs, into the network every project shares.

What can steer traffic outside the project is refused everywhere, at every
start too (the running containers are left as they are): the
boxmunge-proxy key, and ipam addresses outside the private ranges
(RFC 1918, IPv6 ULA). What cannot is refused by deploy, stage, promote and
validate, and an installed release that has it keeps starting, alerted
(compose_validate's lenient_values): private ipam ranges, an IPAM driver
or options, driver_opts other than the MTU, fixed service addresses, and a
service name that does not start with a letter or digit (Compose accepts
`_db`; boxmunge passes names to docker after `--`).
Not relaxed by `security.profile: off`.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any, NamedTuple

PROXY_NETWORK = "boxmunge-proxy"
_PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
_SERVICE_START_RE = re.compile(r"[A-Za-z0-9]")
# A service's per-network keys that place it at a fixed address.
_ADDRESS_KEYS = ("ipv4_address", "ipv6_address", "link_local_ips")
# The only network driver option a project may set: VPS networks often need
# a smaller MTU, which changes nothing about where traffic goes.
_ALLOWED_DRIVER_OPTS = frozenset({"com.docker.network.driver.mtu"})


class NetworkProblems(NamedTuple):
    refused: list[str]    # under every circumstance
    tolerated: list[str]  # refused by deploy; an installed release starts, alerted


def _private(value: Any) -> bool:
    try:
        net = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return False
    return any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE)


def _ipam_addresses(config: Any) -> list[Any] | None:
    """Every address or range an ipam config names; None for a shape that is
    not a list of mappings."""
    if not isinstance(config, list):
        return None
    found: list[Any] = []
    for entry in config:
        if not isinstance(entry, dict):
            return None
        found += [entry[k] for k in ("subnet", "ip_range", "gateway") if entry.get(k)]
        aux = entry.get("aux_addresses")
        found += list(aux.values()) if isinstance(aux, dict) else ([aux] if aux else [])
    return found


def _ipam(key: str, ipam: Any, problems: NetworkProblems) -> None:
    if ipam is None or ipam == {}:
        return
    if not isinstance(ipam, dict):
        problems.refused.append(f"top-level network {key!r}: ipam must be a mapping")
        return
    addresses = _ipam_addresses(ipam.get("config") or [])
    if addresses is None or not all(_private(a) for a in addresses):
        problems.refused.append(
            f"top-level network {key!r} sets ipam addresses outside the private ranges "
            f"(10/8, 172.16/12, 192.168/16, fc00::/7), which take the host's own route "
            f"to them. Remove ipam:; Docker allocates the network's addresses itself.")
    elif any(v for k, v in ipam.items() if not (k == "driver" and v == "default")):
        problems.tolerated.append(
            f"top-level network {key!r} sets ipam (a subnet, gateway, range, IPAM driver "
            f"or options), which can collide with the host's networks. Remove ipam:; "
            f"Docker allocates the network's addresses itself.")


def network_problems(doc: dict[str, Any]) -> NetworkProblems:
    """The proxy network's key, ipam, network driver_opts, fixed service
    addresses and service names, sorted into refused and tolerated."""
    problems = NetworkProblems([], [])
    networks = doc.get("networks")
    for key, decl in (networks.items() if isinstance(networks, dict) else ()):
        decl = {} if decl is None else decl
        if not isinstance(decl, dict):
            continue  # compose_isolation refuses it
        if key == PROXY_NETWORK and not decl.get("external"):
            problems.refused.append(
                f"top-level network {PROXY_NETWORK!r} is the name of the network "
                f"boxmunge shares between projects, and the deployed project merges "
                f"this declaration into it. Remove it; boxmunge attaches routed "
                f"services to {PROXY_NETWORK} itself.")
        _ipam(key, decl.get("ipam"), problems)
        opts = decl.get("driver_opts")
        extra = sorted(str(k) for k in opts if k not in _ALLOWED_DRIVER_OPTS) \
            if isinstance(opts, dict) else ([] if not opts else [repr(opts)])
        if extra:
            problems.tolerated.append(
                f"top-level network {key!r} sets driver_opts {', '.join(extra)}, which "
                f"change how its bridge reaches the host's networks. Remove them (only "
                f"com.docker.network.driver.mtu is allowed).")
    services = doc.get("services")
    for name, svc in (services.items() if isinstance(services, dict) else ()):
        if not _SERVICE_START_RE.match(str(name)):
            problems.tolerated.append(
                f"service {name!r}: a service name must start with a letter or digit. "
                f"Rename the service.")
        nets = svc.get("networks") if isinstance(svc, dict) else None
        for net, cfg in (nets.items() if isinstance(nets, dict) else ()):
            keys = [k for k in (*_ADDRESS_KEYS, "driver_opts")
                    if isinstance(cfg, dict) and cfg.get(k)]
            if keys:
                problems.tolerated.append(
                    f"service {name}: network {net!r} sets {', '.join(keys)}, which fixes "
                    f"the container's address on it. Remove {', '.join(keys)}; Docker "
                    f"assigns the address.")
    return problems
