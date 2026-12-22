# SPDX-License-Identifier: Apache-2.0
"""This box's public addresses, as the DNS preflight compares them.

`public_addresses` in boxmunge.yml, when set, is the whole answer: it is
for a box behind NAT or with a floating IP, whose public address is on no
interface. Otherwise the answer is every globally routable address on the
box's interfaces (`ip -j addr`) that the DNS preflight counts as public
(dns_view.queryable); private, loopback, link-local, site-local and Docker
bridge addresses are not. No IP echo service is asked: that would tell a
third party about this box on every deploy.

No address at all is an error naming the setting, never an empty list
that every record would then fail to match.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
from typing import Any

from boxmunge.config import ConfigError, load_config
from boxmunge.config_values import public_addresses_problem
from boxmunge.dns_view import queryable
from boxmunge.paths import BoxPaths

SETTING = "public_addresses"
IP_TIMEOUT = 10


class BoxAddressError(Exception):
    """This box's public addresses cannot be told."""


def _configured(paths: BoxPaths) -> list[str] | None:
    try:
        config = load_config(paths)
    except ConfigError as e:
        raise BoxAddressError(f"the host config cannot be read: {e}") from e
    value = config.get(SETTING)
    if value is None:
        return None
    problem = public_addresses_problem(value)
    if problem is not None:
        raise BoxAddressError(f"'{SETTING}' in {paths.config_file} must be {problem}")
    return [str(ipaddress.ip_address(a)) for a in value]


def interface_addresses(run: Any = subprocess.run) -> list[str]:
    """Every globally routable address on this box's interfaces."""
    try:
        result = run(["ip", "-j", "addr", "show"], capture_output=True, text=True,
                     check=False, timeout=IP_TIMEOUT)
    except FileNotFoundError as e:
        raise BoxAddressError(f"`ip` (iproute2) is not installed, so this box's "
                              f"addresses cannot be listed ({e})") from e
    except subprocess.TimeoutExpired as e:
        raise BoxAddressError(f"`ip -j addr show` did not finish within {IP_TIMEOUT}s") from e
    if result.returncode != 0:
        raise BoxAddressError(f"`ip -j addr show` failed (exit {result.returncode}): "
                              f"{result.stderr.strip()[:500]}")
    try:
        interfaces = json.loads(result.stdout)
    except ValueError as e:
        raise BoxAddressError(f"`ip -j addr show` printed no JSON: {e}") from e
    found = set()
    for interface in interfaces if isinstance(interfaces, list) else []:
        for info in interface.get("addr_info", []) if isinstance(interface, dict) else []:
            local = info.get("local") if isinstance(info, dict) else None
            try:
                address = ipaddress.ip_address(local) if isinstance(local, str) else None
            except ValueError:
                continue
            # The DNS preflight's own test: is_global alone keeps site-local
            # fec0::/10, which no record can usefully point at.
            if address is not None and queryable(str(address)):
                found.add(str(address))
    return sorted(found)


def box_addresses(paths: BoxPaths, run: Any = subprocess.run) -> tuple[list[str], str]:
    """(this box's public addresses, where they came from). BoxAddressError
    when there are none."""
    configured = _configured(paths)
    if configured is not None:
        if not configured:
            raise BoxAddressError(f"'{SETTING}' in {paths.config_file} is an empty list; "
                                  f"list this box's public addresses, or remove it")
        return configured, f"{SETTING} in {paths.config_file}"
    found = interface_addresses(run)
    if not found:
        raise BoxAddressError(
            f"no interface on this box has a public address (behind NAT, or a floating "
            f"IP?). List the addresses its domains should point at as '{SETTING}' in "
            f"{paths.config_file}, e.g. {SETTING}: [\"203.0.113.10\", \"2001:db8::10\"] (quoted; "
            f"it replaces the interfaces' addresses, so list the IPv6 one too if AAAA "
            f"records point at it)")
    return found, "this box's network interfaces"
