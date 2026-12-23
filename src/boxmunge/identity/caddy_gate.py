# SPDX-License-Identifier: Apache-2.0
"""The Caddy lines that put a project's gated routes behind the identity service.

Every gated host (production and `staging.`) gets, in this order:
1. the client-sent copies of the gate's request headers stripped
   (model.GATE_STRIP_HEADERS and the X-Boxmunge-* prefix);
2. `/__boxmunge/gate/*` proxied to the identity service's front;
3. on each gated route, `forward_auth` to front's `/gate/check?route=<id>`
   before the app's own `reverse_proxy`;
4. on every app `reverse_proxy` of the host (gated or not, WebSocket
   included), the gate cookies removed from `Cookie`, and any app
   `Set-Cookie` that would set one neutralised.

Every request to front carries the proxy token read by Caddy from a
root-only mount at request time (`{file.*}`), so the token never sits in a
deploy-readable site file, plus exactly one `X-Forwarded-For` address
(Caddy's `{client_ip}`, which honours the trusted-CDN setting) and
`X-Forwarded-Proto https`, each overwriting any client copy. Its `Cookie`
holds only the cookies front reads (FRONT_COOKIE_PREFIXES): the app's own
are left out of the copy front gets, and the app still receives them.

If front cannot be reached, a gated route answers 503 and never reaches the
app: the route marks the gate check pending until forward_auth lets the
request through, and the site's error handler answers 503 for any error
while it is still pending. An unreadable token file gives an empty header,
which front refuses (403): fail closed.
"""
from __future__ import annotations

import re
from typing import Any

from boxmunge.identity.membership import gate_route_id as route_id
from boxmunge.identity.model import (
    GATE_COOKIES, GATE_STRIP_HEADER_PREFIXES, GATE_STRIP_HEADERS, IdentitySpec,
    RESERVED_ROUTE_PREFIX,
)

IDP_NETWORK = "boxmunge-idp-ingress"
FRONT_HOST = "boxmunge-idp-front"
# Network-qualified, so Docker's DNS answers it from the IdP network alone.
# A name on boxmunge-proxy spelt like it could still answer Caddy's lookup:
# proxy_names refuses those (front_name_problem).
FRONT_UPSTREAM = f"{FRONT_HOST}.{IDP_NETWORK}:7441"
TOKEN_MOUNT = "/etc/caddy/idp/proxy-token"
TOKEN_HEADER = "X-Idp-Proxy"
GATE_PATH = f"{RESERVED_ROUTE_PREFIX}/gate/*"
GATE_CALLBACK = f"{RESERVED_ROUTE_PREFIX}/gate/callback"
PENDING_VAR = "bm_gate_pending"
# Contract §3.3: with a trusted CDN, reverse_proxy keeps a client's
# X-Forwarded-Host, and front picks the gate host (so the realm and route
# table) from it, so the model's strip list carries it and Caddy sets its own
# on every request to front.
assert "X-Forwarded-Host" in GATE_STRIP_HEADERS, "front picks the gate host from it"
DOWN_MESSAGE = "Sign-in for this page is unavailable right now. Try again in a minute."

# RFC 7230 token characters: what a cookie name is made of. A gate cookie
# name counts wherever it is not glued to another token character, so the
# strip also covers parsers that split on whitespace or commas.
_TCHAR = "!#$%&'*+.^_`|~0-9A-Za-z-"
_NAMES = "__Host-bm-gate(-txn)?"
assert GATE_COOKIES == ("__Host-bm-gate", "__Host-bm-gate-txn"), "regexes below name these"
# Request `Cookie` (per header line): remove each gate pair up to the next ';'.
# The boundary character is consumed with it and every match stops before a
# ';' or at the end, so what is left can never join into a gate name.
COOKIE_STRIP = f"(^|[^{_TCHAR}])[ \\t]*{_NAMES}([^{_TCHAR}][^;]*|$)"
# Then any separators the removal left at the front.
COOKIE_TIDY = r"^[ \t;,]+"
# Response `Set-Cookie` (per line): a line whose cookie name (or, for a
# nameless cookie, whose value) is a gate cookie becomes empty, which a
# browser ignores. Caddy cannot delete one line among several. Applied by a
# deferred `header` op, not reverse_proxy's header_down: Caddy (2.11) skips
# header_down on a WebSocket 101, which would let an app plant a gate cookie
# on an upgrade; a deferred op runs when any response, 101 included, is written.
SET_COOKIE_STRIP = f"^[^{_TCHAR}]*{_NAMES}([^{_TCHAR}].*)?$"


# The start of every cookie name front reads (contract §7).
FRONT_COOKIE_PREFIXES = ("__Host-nbm-", "__Host-bm-gate")
assert all(n.startswith(FRONT_COOKIE_PREFIXES) for n in GATE_COOKIES), "front reads the gate cookies"


def cookie_drop_pattern(prefixes: tuple[str, ...]) -> str:
    """A regex for each `Cookie` pair whose name starts with none of `prefixes`.

    RE2 has no lookahead, so the pattern spells the mismatch out: some
    beginning of a prefix, then a character no prefix has there. The match
    takes the ';' before the pair and stops before the one after it, so
    neighbouring pairs each match and a kept pair keeps its own ';'. Names are
    split on every ';' whatever the quoting, as front splits them. A pair that
    is just the beginning of a prefix (`__Ho`, no '=') is left: it names nothing.
    """
    starts = sorted({p[:i] for p in prefixes for i in range(len(p))})
    mismatches = []
    for start in starts:
        if start.startswith(prefixes):   # already a whole (shorter) prefix: kept
            continue
        following = sorted({p[len(start)] for p in prefixes if p.startswith(start)})
        blank = "" if start else " \\t"   # the blanks before a name are not its first character
        mismatches.append(f"{re.escape(start)}[^{blank};{re.escape(''.join(following))}]")
    return f"(^|;)[ \\t]*({'|'.join(mismatches)})[^;]*"


# Request `Cookie` to front (per header line); COOKIE_TIDY follows it.
FRONT_COOKIE_DROP = cookie_drop_pattern(FRONT_COOKIE_PREFIXES)


def front_name_problem(name: str) -> str | None:
    """Why a DNS name on boxmunge-proxy could be taken for front's, or None:
    front's own name, or any dotted name under it or under the IdP network
    (Docker compares names without case)."""
    n = name.lower().rstrip(".")
    if n == FRONT_HOST or n.startswith(FRONT_HOST + ".") or n.endswith("." + IDP_NETWORK) \
            or n == IDP_NETWORK:
        return (f"{name} on boxmunge-proxy could answer Caddy's lookup of the identity service "
                f"({FRONT_HOST}.{IDP_NETWORK}). Rename the service.")
    return None


def spec_of(manifest: dict[str, Any]) -> IdentitySpec | None:
    """The manifest's validated identity spec, or None when it declares
    neither `identity:` nor a route `gate:`. Raises ValueError naming every
    problem: a site is never generated from an identity block that does not
    validate. The parser is imported only for such manifests, so every other
    manifest's site is generated exactly as before."""
    if "identity" not in manifest and not _any_gate(manifest):
        return None
    from boxmunge.identity.manifest import parse
    spec, errors = parse(manifest)
    if errors:
        raise ValueError("The manifest's identity settings are invalid: " + "; ".join(errors))
    if spec is None:
        raise ValueError("The manifest declares identity, but no identity settings were parsed. "
                         "Check schema_version: 5 and the identity block.")
    return spec


def _any_gate(manifest: dict[str, Any]) -> bool:
    services = manifest.get("services")
    for svc in (services.values() if isinstance(services, dict) else ()):
        routes = svc.get("routes") if isinstance(svc, dict) else None
        if any(isinstance(r, dict) and "gate" in r for r in (routes or ())):
            return True
    return False


def _covers(outer: str, inner: str) -> bool:
    """Whether requests matching route path `inner` can also match `outer`
    (Caddy compares paths without case; `*` only at the end)."""
    o, i = outer.lower(), inner.lower()
    o_pre, i_pre = o.endswith("*"), i.endswith("*")
    o0, i0 = o.rstrip("*"), i.rstrip("*")
    if o_pre and i_pre:
        return i0.startswith(o0) or o0.startswith(i0)
    if o_pre:
        return i0.startswith(o0)
    if i_pre:
        return o0.startswith(i0)
    return o0 == i0


def route_order_warnings(manifest: dict[str, Any]) -> list[str]:
    """Caddy tries a site's routes longest path first (manifest.get_all_routes),
    so a longer route that overlaps a gated one takes those requests with its
    own gate, or none. Valid, so a warning naming both routes. A manifest
    whose identity settings do not parse (refused elsewhere) gets none."""
    from boxmunge.identity.manifest import parse
    spec, errors = parse(manifest)
    if errors or spec is None or not spec.gated:
        return []
    gates = {(g.service, g.path): tuple(sorted(g.roles)) for g in spec.gated}
    routes = []
    for name, svc in (manifest.get("services") or {}).items():
        for route in (svc.get("routes") or []) if isinstance(svc, dict) else []:
            path = route.get("path", "/") if isinstance(route, dict) else route
            if isinstance(path, str):
                routes.append((name, path))
    out = []
    for (gsvc, gpath), roles in sorted(gates.items()):
        for svc, path in routes:
            if len(path) <= len(gpath) or not _covers(gpath, path) or gates.get((svc, path)) == roles:
                continue
            how = ("without a gate" if (svc, path) not in gates
                   else f"with its own gate (roles {list(gates[(svc, path)]) or 'any member'})")
            out.append(f"Route {path} (service {svc}) is longer than the gated route {gpath} (service "
                       f"{gsvc}), so Caddy sends the requests both match to {path}, {how}. Gate {path} "
                       f"the same way, or choose a path outside {gpath}.")
    return out


def gated_routes(spec: IdentitySpec | None, project: str) -> dict[tuple[str, str], str]:
    """(path, service alias) -> route id, for each gated route."""
    if spec is None:
        return {}
    return {(g.path, f"{project}-{g.service}"): route_id(g.service, g.path) for g in spec.gated}


def front_headers(pad: str, *, gate_host: bool) -> list[str]:
    """header_up lines for every request Caddy sends to front. On a gate host
    the client's Authorization (staging basic auth, say) is not front's. The
    Cookie lines run in this order, on Caddy's copy of the request for front."""
    lines = [f"{pad}header_up Host {{host}}",
             f"{pad}header_up {TOKEN_HEADER} {{file.{TOKEN_MOUNT}}}",
             f"{pad}header_up X-Forwarded-For {{client_ip}}",
             f"{pad}header_up X-Forwarded-Proto https",
             f"{pad}header_up X-Forwarded-Host {{host}}",
             f'{pad}header_up Cookie "{FRONT_COOKIE_DROP}" ""',
             f'{pad}header_up Cookie "{COOKIE_TIDY}" ""']
    return lines + ([f"{pad}header_up -Authorization"] if gate_host else [])


def transport_lines(pad: str) -> list[str]:
    """Bounded waits on front: a hung front gives an error, never a held request."""
    return [f"{pad}transport http {{",
            f"{pad}    dial_timeout 3s",
            f"{pad}    response_header_timeout 10s",
            f"{pad}}}"]


def host_lines() -> list[str]:
    """Site-level lines for a gated host: the header strip, front's own
    paths, and the 503 for a gate check that could not run."""
    lines = [f"    request_header -{name}" for name in GATE_STRIP_HEADERS]
    lines += [f"    request_header -{prefix}*" for prefix in GATE_STRIP_HEADER_PREFIXES]
    lines += [f"    handle {GATE_PATH} {{",
              f"        log_skip {GATE_CALLBACK}",   # the authorization code is in its query
              "        request_body {", "            max_size 16KB", "        }",
              f"        reverse_proxy {FRONT_UPSTREAM} {{"]
    lines += front_headers("            ", gate_host=True)
    lines += transport_lines("            ")
    lines += ["        }", "    }",
              "    handle_errors {",
              f"        @{PENDING_VAR} vars {PENDING_VAR} 1",
              f"        header @{PENDING_VAR} Cache-Control no-store",
              f'        respond @{PENDING_VAR} "{DOWN_MESSAGE}" 503',
              "    }"]
    return lines


def forward_auth_lines(rid: str, pad: str) -> list[str]:
    """The gate check for one route, run before the app is proxied. Sets the
    pending mark that the site's error handler turns into a 503."""
    inner = pad + "    "
    return [f"{pad}vars {PENDING_VAR} 1",
            f"{pad}forward_auth {FRONT_UPSTREAM} {{",
            f"{inner}uri /gate/check?route={rid}",
            *front_headers(inner, gate_host=True),
            # A plain GET: a WebSocket upgrade is the app's, not front's.
            f"{inner}header_up -Upgrade",
            *transport_lines(inner),
            f"{pad}}}",
            f"{pad}vars {PENDING_VAR} 0"]


def app_proxy_lines(upstream: str, pad: str) -> list[str]:
    """The app's reverse_proxy on a gated host, gate cookies stripped both
    ways. The Set-Cookie op comes first: inside a `route` it then wraps only
    the app's response, never front's answer to the gate check."""
    inner = pad + "    "
    return [f'{pad}header >Set-Cookie "{SET_COOKIE_STRIP}" ""',
            f"{pad}reverse_proxy {upstream} {{",
            f'{inner}header_up Cookie "{COOKIE_STRIP}" ""',
            f'{inner}header_up Cookie "{COOKIE_TIDY}" ""',
            f"{pad}}}"]


def route_lines(upstream: str, rid: str | None) -> list[str]:
    """The body of one route's `handle` on a gated host (8-space indent)."""
    if rid is None:
        return app_proxy_lines(upstream, "        ")
    return ["        route {", *forward_auth_lines(rid, "            "),
            *app_proxy_lines(upstream, "            "), "        }"]


def reserved_path_problem(path: str) -> str | None:
    """Caddy matches paths case-insensitively, so a project route anywhere
    under /__boxmunge, in any case, could take the platform's gate paths."""
    if path.lower().startswith(RESERVED_ROUTE_PREFIX.lower()):
        return (f"Route {path} is under {RESERVED_ROUTE_PREFIX}/ (Caddy compares paths without "
                f"case), which boxmunge reserves for the sign-in gate. Choose another path.")
    return None


def hidden_by_override(spec: IdentitySpec | None, override_name: str) -> str | None:
    """Why an operator override cannot stand in for a site with gated routes."""
    if spec is None or not spec.gated:
        return None
    paths = ", ".join(sorted({g.path for g in spec.gated}))
    return (f"{override_name} replaces the generated site, so the gate on {paths} would not "
            f"apply. Remove the override or the gate.")
