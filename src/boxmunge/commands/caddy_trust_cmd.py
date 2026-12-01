# SPDX-License-Identifier: Apache-2.0
"""_caddy-trust-apply: make Caddy and CrowdSec follow boxmunge.yml's `cdn`
block (cdn_trust). install.sh runs it on every install and upgrade; an
operator runs it after editing the block. Root only: it writes the
Caddyfile and CrowdSec's parsers."""
from __future__ import annotations

import sys

from boxmunge import cdn_trust
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths

COMMAND = "_caddy-trust-apply"
COMPONENT = "caddy-trust"


def cmd_caddy_trust_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes the Caddyfile and CrowdSec's parsers. Run: "
              f"sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        changed = cdn_trust.apply(paths)
    except cdn_trust.CaddyfileShape as e:
        print(f"ERROR: {e}", file=sys.stderr)
        log_error(COMPONENT, str(e), paths)
        sys.exit(cdn_trust.EXIT_SHAPE)
    except cdn_trust.CdnTrustError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        log_error(COMPONENT, str(e), paths)
        sys.exit(1)
    if changed:
        message = f"CDN trust settings applied to {' and '.join(changed)}"
        log_operation(COMPONENT, message, paths)
        print(message)
    else:
        print("CDN trust settings already applied.")
