# SPDX-License-Identifier: Apache-2.0
"""_caddy-metrics-apply: turn on Caddy's per-host metrics on their unix
socket in /config (caddy_metrics_config). install.sh runs it on every
install and upgrade, after Caddy is recreated. Any failure leaves the
Caddyfile as it was. Root only: it writes the Caddyfile."""
from __future__ import annotations

import sys

from boxmunge import caddy_metrics_config
from boxmunge.cdn_trust import EXIT_SHAPE, CaddyfileShape
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths

COMMAND = "_caddy-metrics-apply"
COMPONENT = "caddy-metrics"


def cmd_caddy_metrics_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes the Caddyfile. Run: sudo boxmunge-server {COMMAND}",
              file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        changed = caddy_metrics_config.apply(paths)
    except CaddyfileShape as e:
        message = (f"{paths.caddyfile} was not changed: {e}. Caddy's traffic metrics stay off "
                   f"until it is fixed by hand")
        print(f"ERROR: {message}", file=sys.stderr)
        log_error(COMPONENT, message, paths)
        sys.exit(EXIT_SHAPE)
    except (caddy_metrics_config.MetricsConfigError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        log_error(COMPONENT, str(e), paths)
        sys.exit(1)
    if changed:
        log_operation(COMPONENT, "Caddy's traffic metrics turned on (unix socket only)", paths)
        print("Caddy's traffic metrics turned on (unix socket only).")
    else:
        print("Caddy's traffic metrics already on.")
