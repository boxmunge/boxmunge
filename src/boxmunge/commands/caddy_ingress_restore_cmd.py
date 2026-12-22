# SPDX-License-Identifier: Apache-2.0
"""_caddy-ingress-restore: put the UI's ingress networks (the gate's and each
plugin's) back into caddy/compose.yml. install.sh copies that file from the
release bundle, which knows none of them, then recreates Caddy: without this
step the recreated Caddy cannot reach the gate or the dashboard (502).
Writes the Compose file only; nothing is recreated. Run as root."""
from __future__ import annotations

import sys

from boxmunge.paths import BoxPaths

COMMAND = "_caddy-ingress-restore"


def cmd_caddy_ingress_restore(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    import yaml

    from boxmunge.plugin_host import restore_ingress_networks
    from boxmunge.state import StateError
    try:
        restore_ingress_networks(BoxPaths())
    except (OSError, ValueError, StateError, yaml.YAMLError) as e:
        print(f"ERROR: the UI's networks were not put back in caddy/compose.yml: {e}", file=sys.stderr)
        sys.exit(1)
