# SPDX-License-Identifier: Apache-2.0
"""Where an alert channel may send: the URL and address rules (no network).

A channel URL is https, or http only with the owner's explicit
`allow_private` opt-in (a self-hosted ntfy on the LAN or a tailnet). No
userinfo. Addresses are judged by `address_problem`, both for an IP written
in the URL (here) and for every address its host resolves to (http.py,
which then connects to the vetted address):

- loopback, link-local (cloud metadata lives there), multicast, unspecified,
  reserved and the IPv6 transition ranges (NAT64, 6to4, Teredo): always refused;
- private (RFC 1918, 100.64/10 shared/tailnet, fc00::/7): allow_private only;
- any other address that is not global (documentation, benchmarking): refused.

No message holds the URL: paths and queries often carry a token.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

MAX_URL = 2048
PRIVATE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"))
# IPv6 ranges that carry IPv4 (NAT64, 6to4, Teredo): their real destination
# is an IPv4 address this module never sees, so they are never sent to.
TRANSITION = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "2002::/16", "2001::/32"))
_HOST_LABEL = re.compile(r"[A-Za-z0-9.:-]+")

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _plain(ip: Address) -> Address:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_private(ip: Address) -> bool:
    ip = _plain(ip)
    return any(ip in net for net in PRIVATE if net.version == ip.version)


def address_problem(ip: Address, *, allow_private: bool, https: bool) -> str | None:
    """Why this box must not send an alert to `ip`, or None."""
    ip = _plain(ip)
    if isinstance(ip, ipaddress.IPv6Address) and any(ip in net for net in TRANSITION):
        return "it is an IPv6 transition address (NAT64, 6to4 or Teredo)"
    if (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
            or ip.is_reserved):
        return "it is a loopback, link-local, multicast or reserved address"
    if is_private(ip):
        if not allow_private:
            return ("it is a private address; set allow_private: true for a server on your "
                    "own network")
        return None
    if not ip.is_global:
        return "it is not a public internet address"
    if not https:
        return "plain http is allowed only to a private address (allow_private: true)"
    return None


def url_problem(url: object, *, allow_private: bool = False) -> str | None:
    """Why `url` cannot be a channel URL, or None. Never quotes it."""
    if not isinstance(url, str) or not url:
        return "must be a URL"
    if len(url) > MAX_URL or any(c.isspace() or ord(c) < 32 for c in url):
        return f"must be one URL of at most {MAX_URL} characters, without spaces"
    if not url.isascii():
        return ("must be plain ASCII (write a non-ASCII host in its xn-- form and "
                "percent-encode the path)")
    try:
        parts = urllib.parse.urlsplit(url)
        host, _port = parts.hostname, parts.port
    except ValueError:
        return "is not a valid URL"
    if parts.scheme == "http" and not allow_private:
        return "must use https (plain http needs allow_private: true and a private address)"
    if parts.scheme not in ("http", "https"):
        return "must start with https://"
    if parts.username is not None or parts.password is not None:
        return "must not hold a user name or password before the host"
    if not host or not _HOST_LABEL.fullmatch(host):
        return "must name a host"
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        return None
    wrong = address_problem(literal, allow_private=allow_private, https=parts.scheme == "https")
    return None if wrong is None else f"cannot be used: {wrong}"


def host_label(url: str) -> str:
    """scheme://host only (never a path, query or port), or "<invalid url>"."""
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return "<invalid url>"
    if parts.scheme not in ("http", "https") or not host or not _HOST_LABEL.fullmatch(host):
        return "<invalid url>"
    return f"{parts.scheme}://{host}"
