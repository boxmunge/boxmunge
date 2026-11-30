# SPDX-License-Identifier: Apache-2.0
"""_supply-chain-grandfather: install.sh's step before the Caddy seed
(supply_chain.grandfather). Root only: it takes every project's lock and
asks Docker what each runs. Not in the deploy shell."""
from __future__ import annotations

import sys
from datetime import datetime, timezone

from boxmunge.fs_nofollow import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.grandfather import GrandfatherFailed, grandfather

COMMAND = "_supply-chain-grandfather"
COMPONENT = "supply-chain"
_TONIGHT = "tonight's container-update identifies them"


def _unidentified(left: dict[str, list[str]]) -> list[str]:
    return [f"  {target}: {', '.join(services)}" for target, services in sorted(left.items())]


def cmd_supply_chain_grandfather(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args, max_positional=0)
    if not running_as_root():
        print(f"ERROR: {COMMAND} takes every project's lock and asks Docker what it runs, "
              f"as root. Run: sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        left = grandfather(paths, datetime.now(timezone.utc))
    except GrandfatherFailed as e:
        lines = [f"  {t}: {why}" for t, why in sorted(e.failures.items())]
        message = (f"the running digests of {', '.join(sorted(e.failures))} were not "
                   f"recorded as approved; nothing was stopped or pulled, and {_TONIGHT}. "
                   f"To record them now, fix the cause and run: sudo boxmunge-server {COMMAND}")
        log_error(COMPONENT, f"{message}: {e}", paths)
        print(f"ERROR: {message}\n" + "\n".join(lines), file=sys.stderr)
        _report(e.unidentified)
        sys.exit(1)
    done = "running images were recorded as approved; nothing was frozen"
    log_operation(COMPONENT, done, paths)
    print(done)
    _report(left)


def _report(left: dict[str, list[str]]) -> None:
    if left:
        print(f"Not yet identified (no registry digest to record; {_TONIGHT}):")
        print("\n".join(_unidentified(left)))
