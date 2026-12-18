# SPDX-License-Identifier: Apache-2.0
"""Caddy's HTTP metrics, on by default, served on a unix socket only.

Two managed regions of the Caddyfile, each between marker comments and
rewritten whole (in place: the container bind-mounts the file):
- in the global options, `metrics { per_host }`: request counts, status
  codes, durations and response sizes per configured host (anything else is
  `_other`, so no client can grow the label set);
- just after the global options, a site bound to a unix socket in Caddy's
  /config volume (caddy_config) that serves those metrics and nothing else.
  No TCP port: never reachable from outside or from project containers, and
  Caddy's admin API stays where it was. Every release's caddy/compose.yml
  mounts /config, so a Caddy recreated from an older bundle still starts.

`caddy validate` never binds a listener, so only a reload proves the site
can listen. apply therefore checks first that the running Caddy has /config
mounted, and puts the old file back on any failure of the reload. With no
Caddy container yet (a fresh install), or one that is stopped, the file is
written and Caddy loads it when it starts.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from boxmunge.cdn_trust import CaddyfileShape, global_block, write_in_place
from boxmunge.docker import (
    CaddyConfigRejected, DockerError, ReservedHostSites, caddy_config_lock, caddy_reload_locked,
    container_running,
)
from boxmunge.traffic_shield.caddy_metrics import (
    CADDY_CONTAINER, METRICS_HOST, SOCKET_DIR, SOCKET_NAME, NoCaddy, find_socket,
)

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
    """The Caddyfile text with both regions as this release writes them.
    The options region is replaced where it is when that is inside the
    global block (so _caddy-trust-apply's region and this never trade
    places), else moved to the block's end; the site always goes just after
    the global block, wherever it was found."""
    lines = text.split("\n")
    site = _find(lines, SITE_REGION)
    if site is not None:
        del lines[site[0]:site[1] + 1]
    _, close = global_block(lines)
    found = _find(lines, GLOBAL_REGION)
    if found is not None and found[1] < close:
        lines[found[0]:found[1] + 1] = GLOBAL_REGION
    else:
        if found is not None:
            del lines[found[0]:found[1] + 1]
            _, close = global_block(lines)
        lines[close:close] = GLOBAL_REGION
    _, close = global_block(lines)
    lines[close + 1:close + 1] = SITE_REGION
    return "\n".join(lines)


def _caddy_has_config_mount() -> bool:
    """True when the Caddy container has /config mounted, False when there is
    no Caddy container. MetricsConfigError when it runs without the mount or
    Docker cannot say."""
    try:
        find_socket()
        return True
    except NoCaddy:
        return False
    except LookupError as e:
        raise MetricsConfigError(f"{e}, so the metrics socket could not be bound and the Caddyfile "
                                 f"was not changed. Recreate Caddy from caddy/compose.yml first") from e
    except (DockerError, ValueError) as e:
        raise MetricsConfigError(f"cannot tell how {CADDY_CONTAINER} was started ({e}); the Caddyfile "
                                 f"was not changed") from e


def _refusal(e: BaseException) -> str:
    kept = "The Caddyfile was put back as it was."
    if isinstance(e, ReservedHostSites):
        return f"Caddy was not reloaded because a site file names a reserved host: {e} {kept}"
    if isinstance(e, CaddyConfigRejected):
        return f"Caddy refused its metrics settings (a Caddy older than 2.9?): {e} {kept}"
    return f"Caddy did not load its metrics settings: {e} {kept}"


def apply(paths: BoxPaths) -> bool:
    """Write the regions and reload Caddy; True when the file changed.
    CaddyfileShape and MetricsConfigError leave the file as it was."""
    with caddy_config_lock(paths.state):
        old = paths.caddyfile.read_text(encoding="utf-8")
        new = with_metrics(old)
        if new == old:
            return False
        if not _caddy_has_config_mount():
            write_in_place(paths.caddyfile, new)   # fresh install: Caddy loads it when it starts
            return True
        write_in_place(paths.caddyfile, new)
        try:
            caddy_reload_locked(paths.caddy)
        except BaseException as e:
            if (type(e) is DockerError and not isinstance(e, CaddyConfigRejected)
                    and not container_running(CADDY_CONTAINER)):
                # Stopped, with /config mounted: it loads the file when it starts.
                print(f"  WARN: {e} The Caddyfile is changed; Caddy loads it when it starts.")
                return True
            write_in_place(paths.caddyfile, old)
            # A failure can come after Caddy loaded the new file (caddy_site_guard's
            # after_reload check): load the old one again, so the running config
            # and the file never disagree. Failing before any load, this loads
            # nothing either.
            again = _reload_old(paths)
            if isinstance(e, (DockerError, ValueError)):
                raise MetricsConfigError(_refusal(e) + again) from e
            raise
        return True


def _reload_old(paths: BoxPaths) -> str:
    """Reload the restored Caddyfile; what went wrong, or "" when it loaded."""
    try:
        caddy_reload_locked(paths.caddy)
    except Exception as e:  # noqa: BLE001 - named in the error raised for the first failure
        return (f" Reloading the restored Caddyfile failed too ({e}); run doctor, and reload "
                f"Caddy once the cause is fixed.")
    return ""
