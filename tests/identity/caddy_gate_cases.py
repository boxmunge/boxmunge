"""Shared P2 test helpers: a sample gated manifest (parsed by the real
identity.manifest, route ids from identity.membership.gate_route_id), Caddy's
header rewrites emulated, and an RFC 6265 cookie parser.
"""
from __future__ import annotations

import re

PROJECT = "shop"
HOSTS = ["shop.example.com", "www.shop.example.com"]
ADMIN_ROUTE_ID = "g-50593ac22e94aef485e2"   # pinned: ("web", "/admin*")


def manifest(*, ws: bool = True) -> dict:
    services = {
        "web": {"port": 8000, "routes": [{"path": "/"}, {"path": "/admin*", "gate": {"roles": ["admin"]}}]},
    }
    if ws:
        services["live"] = {"port": 9000, "routes": [{"path": "/ws*", "gate": True}]}
    return {"schema_version": 5, "project": PROJECT, "hosts": list(HOSTS), "services": services,
            "identity": {"auth_host": "auth.example.com", "roles": ["admin"]}}


# Contract §7.1 vectors 1-8: (number, Cookie lines sent, cookies the app parses).
_G, _T = "__Host-bm-gate", "__Host-bm-gate-txn"
COOKIE_VECTORS = [
    (1, [f"{_G}=abc"], []),
    (2, [f"a=1; {_G}=abc; b=2"], [("a", "1"), ("b", "2")]),
    (3, [f"{_G}=abc;b=2"], [("b", "2")]),
    (4, [f"a=1;   {_G}  =abc ;b=2"], [("a", "1"), ("b", "2")]),
    (5, [f"{_T}=x; {_G}=y"], []),
    (6, [f"{_G}x=1; {_G}-other=2"], [(f"{_G}x", "1"), (f"{_G}-other", "2")]),
    (7, ["__host-bm-gate=1; __HOST-BM-GATE=2"], [("__host-bm-gate", "1"), ("__HOST-BM-GATE", "2")]),
    (8, [f"a=1; {_G}=x", f"{_T}=y; b=2"], [("a", "1"), ("b", "2")]),
]


# --- the site, as Caddy would read it -------------------------------------

def handle_block(site: str, path: str | None) -> str:
    """The text of `handle <path> {` (None: the catch-all `handle {`) up to
    its closing line at the same indent."""
    opener = "    handle {" if path is None else f"    handle {path} {{"
    lines = site.split("\n")
    start = lines.index(opener)
    end = lines.index("    }", start)
    return "\n".join(lines[start:end + 1])


_OP = re.compile(r'^\s*header_(up|down) (\S+) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$')
# A deferred response op (`header >Field "re" "repl"`): what the client gets.
_DEFERRED = re.compile(r'^\s*header >(\S+) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$')


def rewrites(block: str) -> list[tuple[str, str, str, str]]:
    """(direction, field, regex, replacement) of each regex header op on the
    app's request (reverse_proxy header_up) and its response (a deferred
    `header >` op before the app's reverse_proxy), in order."""
    app_at = block.rindex("reverse_proxy ")
    found = []
    for line in block[:app_at].split("\n"):
        m = _DEFERRED.match(line)
        if m:
            found.append(("down", m.group(1), m.group(2), m.group(3)))
    for line in block[app_at:].split("\n"):
        m = _OP.match(line)
        if m:
            found.append((m.group(1), m.group(2), m.group(3), m.group(4)))
    return found


def apply(ops, direction: str, field: str, values: list[str]) -> list[str]:
    """Caddy's header replace: each op, in order, on every value of the
    field (Go's regexp.ReplaceAllString; these patterns mean the same in
    Python's re)."""
    out = list(values)
    for d, f, pattern, repl in ops:
        if d == direction and f == field:
            out = [re.sub(pattern, repl, v) for v in out]
    return out


# --- RFC 6265 parsing (what a browser or server would see) ----------------

def request_cookies(header_values: list[str]) -> list[tuple[str, str]]:
    """Server-side parse of Cookie header lines: split on ';', name before
    the first '=' (trimmed), a pair without '=' is a nameless value."""
    pairs = []
    for value in header_values:
        for part in value.split(";"):
            part = part.strip(" \t")
            if not part:
                continue
            name, eq, val = part.partition("=")
            pairs.append((name.strip(" \t"), val.strip(" \t")) if eq else ("", part))
    return pairs


def set_cookie_name(line: str) -> str | None:
    """The cookie a browser would store from one Set-Cookie line (RFC 6265
    §5.2, with 6265bis nameless cookies, which a browser sends as the bare
    value), or None when it ignores the line."""
    pair = line.split(";", 1)[0]
    if "=" not in pair:
        value = pair.strip(" \t")
        return value or None
    name, _, value = pair.partition("=")
    name, value = name.strip(" \t"), value.strip(" \t")
    if not name and not value:
        return None
    return name if name else value   # nameless: sent as its value
