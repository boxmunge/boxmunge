"""Checks that act on the box, each behind its own flag.

CLIENT-IP: a stand-in client in a network namespace (as the 0.13.6 IPv6
gate did) requests a site over IPv4 and IPv6, and Caddy's access log must
show the client's own address, not a Docker gateway. The namespace and its
veth pair are removed afterwards, whatever happens.
"""
from __future__ import annotations

import re
import time

from gate_harness import parse
from gate_harness.core import BOX, Ctx, HarnessError, Result, failed, passed

NS, VETH_HOST, VETH_NS = "bmgate", "bmgateh", "bmgaten"
H4, N4 = "198.18.77.1", "198.18.77.2"
H6, N6 = "fd00:b7::1", "fd00:b7::2"
SITES = "/opt/boxmunge/caddy/sites"


def client_ip_problems(seen: list[tuple[str, str, str]], expected: dict[str, str]) -> list[str]:
    """`expected` maps each request's user agent to its source address."""
    by_ua = {ua: client for ua, _, client in seen}
    problems = []
    for ua, src in expected.items():
        got = by_ua.get(ua)
        if got is None:
            problems.append(f"{src}: no access-log entry")
        elif got != src:
            problems.append(f"{src}: Caddy logged client_ip {got}")
    return problems


def _first(cmd_out: str, pattern: str) -> str | None:
    m = re.search(pattern, cmd_out, re.M)
    return m.group(1) if m else None


def _site_host(ctx: Ctx) -> str:
    if ctx.opts.probe_host:
        return ctx.opts.probe_host
    for path in ctx.glob(f"{SITES}/*.conf"):
        host = _first(ctx.read(path) or "", r"^([a-z0-9.-]+\.[a-z]+)\b")
        if host:
            return host
    raise HarnessError(f"no site in {SITES}; pass --probe-host")


def _sh(ctx: Ctx, *argv: str) -> None:
    cmd = ctx.run(list(argv))
    if not cmd.ok:
        raise HarnessError(f"{' '.join(argv)} failed: {cmd.err.strip()[:160]}")


def _teardown(ctx: Ctx) -> None:
    ctx.run(["ip", "netns", "del", NS])
    ctx.run(["ip", "link", "del", VETH_HOST])


def _setup(ctx: Ctx) -> None:
    _teardown(ctx)
    _sh(ctx, "ip", "netns", "add", NS)
    _sh(ctx, "ip", "link", "add", VETH_HOST, "type", "veth", "peer", "name", VETH_NS)
    _sh(ctx, "ip", "link", "set", VETH_NS, "netns", NS)
    _sh(ctx, "ip", "addr", "add", f"{H4}/30", "dev", VETH_HOST)
    _sh(ctx, "ip", "-6", "addr", "add", f"{H6}/64", "dev", VETH_HOST, "nodad")
    _sh(ctx, "ip", "link", "set", VETH_HOST, "up")
    nx = ["ip", "netns", "exec", NS]
    _sh(ctx, *nx, "ip", "link", "set", "lo", "up")
    _sh(ctx, *nx, "ip", "addr", "add", f"{N4}/30", "dev", VETH_NS)
    _sh(ctx, *nx, "ip", "-6", "addr", "add", f"{N6}/64", "dev", VETH_NS, "nodad")
    _sh(ctx, *nx, "ip", "link", "set", VETH_NS, "up")
    _sh(ctx, *nx, "ip", "route", "add", "default", "via", H4)
    _sh(ctx, *nx, "ip", "-6", "route", "add", "default", "via", H6)
    time.sleep(2)


@BOX.check("CLIENT-IP", flag="probe-client-ip")
def check_client_ip(ctx: Ctx) -> Result:
    """Caddy logs a stand-in client's real IPv4 and IPv6 address (netns probe)."""
    dev = _first(ctx.run(["ip", "-o", "route", "show", "default"]).out, r"\bdev (\S+)")
    if dev is None:
        raise HarnessError("no default route")
    g4 = _first(ctx.run(["ip", "-4", "-o", "addr", "show", "dev", dev]).out, r"inet (\S+)/")
    if g4 is None:
        raise HarnessError(f"no IPv4 address on {dev}; the probe cannot reach Caddy over IPv4")
    out6 = ctx.run(["ip", "-6", "-o", "addr", "show", "dev", dev]).out
    g6 = _first(out6, r"inet6 (\S+)/\d+ scope (?:global|site)")
    host = _site_host(ctx)
    tag = f"gatecheck-{int(time.time())}"
    targets = [(g4, N4)] + ([(f"[{g6}]", N6)] if g6 else [])
    expected = {}
    try:
        _setup(ctx)
        for target, src in targets:
            ua = f"{tag}-{src}"
            ctx.run(["ip", "netns", "exec", NS, "curl", "-sk", "-o", "/dev/null", "-m", "10",
                     "--interface", src, "-w", "%{http_code}", "-A", ua,
                     "--resolve", f"{host}:443:{target}", f"https://{host}/"])
            expected[ua] = src
        time.sleep(2)
        logs = ctx.run(["docker", "logs", "--since", "5m", "boxmunge-caddy"])
    finally:
        _teardown(ctx)
    problems = client_ip_problems(parse.caddy_client_ips(logs.out, tag), expected)
    no_v6 = "" if g6 else "; v6 not probed (no global or site IPv6 address on " + dev + ")"
    if problems:
        return failed("; ".join(problems) + no_v6)
    return passed(f"{host}: client_ip = source for {', '.join(expected.values())}{no_v6}")
