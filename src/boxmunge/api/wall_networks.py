# SPDX-License-Identifier: Apache-2.0
"""A status screen's optional network limit: IPv4 and IPv6 ranges its display may use.

The address checked is the one Caddy hands the gate as X-Real-IP ({client_ip}).
Behind a CDN that is the visitor only once cdn.trusted_proxies is set (cdn_trust);
otherwise it is the CDN's edge, and a limit naming the display's own network
refuses it, which fails closed. A raw X-Forwarded-For is never read."""
import ipaddress
import re

MAX_NETWORKS = 16
# Broader ranges than these are not a meaningful limit on where a display sits.
MIN_PREFIX = {4: 8, 6: 16}
_SHAPE = re.compile(r'[0-9A-Fa-f.:]{2,39}(?:/[0-9]{1,3})?')
_MAPPED = ipaddress.ip_network('::ffff:0:0/96')


class NetworkError(ValueError):
    """An allowlist entry or list that is not a valid, specific network limit."""


def _network(entry):
    if not isinstance(entry, str) or not _SHAPE.fullmatch(entry):
        raise NetworkError(f'{str(entry)[:50]!r} is not an IPv4 or IPv6 range such as 81.187.83.0/24 or 2001:db8::/48.')
    try:
        network = ipaddress.ip_network(entry, strict=True)
    except ValueError as exc:
        if 'host bits set' in str(exc):
            fixed = ipaddress.ip_network(entry, strict=False)
            raise NetworkError(f'{entry} has address bits after the prefix; write it as {fixed}.') from exc
        raise NetworkError(f'{entry!r} is not an IPv4 or IPv6 range such as 81.187.83.0/24 or 2001:db8::/48.') from exc
    if network.prefixlen < MIN_PREFIX[network.version]:
        raise NetworkError(f'{entry} is too broad to limit a screen; use /{MIN_PREFIX[network.version]} '
                           f'or narrower for IPv{network.version}.')
    if network.version == 6 and (network.subnet_of(_MAPPED) or _MAPPED.subnet_of(network)):
        raise NetworkError(f'Write {entry} in IPv4 form, for example 81.187.83.0/24.')
    return network


def canonical(entries):
    """The list as stored: each range in its standard form. Refuses anything not strictly valid."""
    if not isinstance(entries, list):
        raise NetworkError('Send the allowed networks as a list.')
    if len(entries) > MAX_NETWORKS:
        raise NetworkError(f'A status screen allows at most {MAX_NETWORKS} networks.')
    result = []
    for entry in entries:
        text = str(_network(entry))
        if text in result:
            raise NetworkError(f'{text} is listed twice.')
        result.append(text)
    return result


def stored(entries):
    """A stored limit must already be canonical: anything else means the store was changed by hand."""
    if canonical(entries) != entries or not entries:
        raise NetworkError('A status screen network limit is not in its stored form.')
    return entries


def client_address(value):
    """The display's address as the box sees it, or None when it is missing or unreadable.
    An IPv4 address carried in IPv6 (::ffff:a.b.c.d) is its IPv4 address; a zone id is refused."""
    if not isinstance(value, str) or not 2 <= len(value) <= 45 or '%' in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def permits(allow, value):
    """True when the screen has no limit, or the address lies in one of its ranges.
    A limited screen refuses an address it cannot read."""
    if not allow:
        return True
    address = client_address(value)
    return address is not None and any(address in ipaddress.ip_network(entry) for entry in allow)
