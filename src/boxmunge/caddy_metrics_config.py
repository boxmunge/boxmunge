# SPDX-License-Identifier: Apache-2.0
"""Caddy's HTTP metrics, on by default, served on a unix socket only.

Two managed regions of the Caddyfile, each between marker comments and
rewritten whole (in place: the container bind-mounts the file):
- in the global options, `metrics { per_host }`: request counts, status
  codes, durations and response sizes per configured host (anything else is
  `_other`, so no client can grow the label set);
- just after the global options, a site bound to a unix socket in the
  `caddy_metrics` volume (caddy/compose.yml) that serves those metrics and
  nothing else. No TCP port: never reachable from outside or from project
  containers, and Caddy's admin API stays where it was.

install.sh applies it on every install and upgrade, after Caddy is recreated
with the volume. Caddy refusing the result (a Caddy older than 2.9 has no
`metrics` option; a Caddy not yet recreated has no volume to bind in) puts
the old file back: traffic.get then says the metrics are not enabled.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.cdn_trust import CaddyfileShape, global_block, write_in_place
from boxmunge.docker import CaddyConfigRejected, DockerError, caddy_config_lock, caddy_reload_locked
from boxmunge.traffic_shield.caddy_metrics import METRICS_HOST, SOCKET_DIR, SOCKET_NAME

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

GLOBAL_REGION = [
    "    # >>> boxmunge traffic metrics (managed, do not edit)",
    "    metrics {",
    "        per_host",
    "    }",
    "    # <<< boxmunge traffic metrics",
]
SITE_REGION = [
    "# >>> boxmunge metrics listener (managed, do not edit): a unix socket, never a port",
    f"http://{METRICS_HOST} {{",
    f"    bind unix/{SOCKET_DIR}/{SOCKET_NAME}",
    "    metrics",
    "}",
    "# <<< boxmunge metrics listener",
]


class MetricsConfigError(Exception):
    """Caddy's metrics could not be turned on; the message says why."""


def _find(lines: list[str], region: list[str]) -> tuple[int, int] | None:
    begin, end = region[0], region[-1]
    if lines.count(begin) > 1 or lines.count(end) > 1:
        raise CaddyfileShape(f"it has '{begin.strip()}' or its end line more than once; remove "
                             "all but one pair (or all of them) by hand")
    if begin not in lines:
        if end in lines:
            raise CaddyfileShape(f"it has '{end.strip()}' without its start line")
        return None
    first = lines.index(begin)
    if end not in lines[first:]:
        raise CaddyfileShape(f"it has '{begin.strip()}' but not its end line")
    return first, lines.index(end, first)


def with_metrics(text: str) -> str:
    """The Caddyfile text with both regions as this release writes them:
    each replaced where it is (so _caddy-trust-apply's region and these never
    trade places), or added: the options before the global block's end, the
    site just after it."""
    lines = text.split("\n")
    for region, inside in ((GLOBAL_REGION, True), (SITE_REGION, False)):
        found = _find(lines, region)
        if found is not None:
            lines[found[0]:found[1] + 1] = region
            continue
        _, close = global_block(lines)
        at = close if inside else close + 1
        lines[at:at] = region
    _, close = global_block(lines)
    site = _find(lines, SITE_REGION)
    if site is not None and site[0] < close:
        raise CaddyfileShape("its metrics listener site is inside the global options block")
    return "\n".join(lines)


def apply(paths: BoxPaths) -> bool:
    """Write the regions and reload Caddy; True when the file changed.
    CaddyfileShape leaves the file as it is; MetricsConfigError when Caddy
    refused the result (the old file is back)."""
    with caddy_config_lock(paths.state):
        old = paths.caddyfile.read_text(encoding="utf-8")
        new = with_metrics(old)
        if new == old:
            return False
        write_in_place(paths.caddyfile, new)
        try:
            caddy_reload_locked(paths.caddy)
        except CaddyConfigRejected as e:
            write_in_place(paths.caddyfile, old)
            raise MetricsConfigError(f"Caddy refused its metrics settings, so the Caddyfile was left "
                                     f"as it was (a Caddy older than 2.9, or one not yet recreated "
                                     f"with the caddy_metrics volume?): {e}") from e
        except DockerError as e:
            print(f"  WARN: {e} The Caddyfile is changed; Caddy loads it when it starts.")
        return True
