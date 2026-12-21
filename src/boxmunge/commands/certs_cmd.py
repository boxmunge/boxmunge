# SPDX-License-Identifier: Apache-2.0
"""boxmunge certs retry <project> [--dns-pending]

Ask Caddy again, now, for the project's hosts that have no valid
certificate (certs_retry): DNS preflight, a 15-minute cooldown, a forced
Caddy reload, then up to two minutes of watching. The action API runs the
same core as project.certs_retry.
"""
from __future__ import annotations

import sys

from boxmunge.commands.argv import parse_args, require_project_name, usage_error
from boxmunge.dns_preflight import FLAG, dns_pending
from boxmunge.fileutil import LockError, project_lock
from boxmunge.paths import BoxPaths

SUBCOMMANDS = ("retry",)


def run_certs_retry(project: str, paths: BoxPaths, *, pending: bool = False) -> int:
    from boxmunge.certs_retry import retry_locked
    try:
        with dns_pending(pending), project_lock(project, paths):
            return retry_locked(project, paths).rc
    except LockError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def cmd_certs(args: list[str]) -> None:
    parsed = parse_args("certs", args, flags={FLAG}, min_positional=2, max_positional=2)
    sub, name = parsed.positional
    if sub not in SUBCOMMANDS:
        usage_error("certs", f"unknown subcommand {sub!r} (certs takes: "
                             f"{', '.join(SUBCOMMANDS)})")
    project = require_project_name("certs", name, paths=BoxPaths())
    sys.exit(run_certs_retry(project, BoxPaths(), pending=parsed.has(FLAG)))
