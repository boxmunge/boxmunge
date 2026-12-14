# SPDX-License-Identifier: Apache-2.0
"""_caddy-sites-check: exit 1, saying why, while a file in caddy/sites names
a host the platform reserves (caddy_site_guard). install.sh runs it before
each step that makes Caddy load its site files outside caddy_reload_locked:
recreating the container, and the issuer and email steps' reload and
restart. Reads only."""
from __future__ import annotations

import sys

from boxmunge.caddy_site_guard import refusal
from boxmunge.paths import BoxPaths

COMMAND = "_caddy-sites-check"


def cmd_caddy_sites_check(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    why = refusal(BoxPaths())
    if why:
        print(f"ERROR: {why}", file=sys.stderr)
        sys.exit(1)
