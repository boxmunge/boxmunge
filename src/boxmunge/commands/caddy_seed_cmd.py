# SPDX-License-Identifier: Apache-2.0
"""_supply-chain-caddy-seed <floor>: install.sh's step before it starts
Caddy (supply_chain.caddy_digest.seed). Root only: it writes Caddy's
root:deploy compose override. Not in the deploy shell."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.fs_nofollow import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
from boxmunge.supply_chain.caddy_digest import TARGET, override_path, seed
from boxmunge.supply_chain.ledger import read_ledger

COMMAND = "_supply-chain-caddy-seed"
COMPONENT = "supply-chain"


def cmd_supply_chain_caddy_seed(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=1)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes Caddy's root:deploy compose override, which only "
              f"root can do. Run: sudo boxmunge-server {COMMAND} <floor>", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    floor = Path(parsed.positional[0])
    try:
        seed(paths, floor, datetime.now(timezone.utc))
        approved = read_ledger(paths, TARGET).services["caddy"].approved
    except StateError as e:
        message = (f"Caddy's approved digest was not written: {e}. Fix it, then run the "
                   f"install again (or: sudo boxmunge-server {COMMAND} {floor})")
        log_error(COMPONENT, message, paths)
        print(f"ERROR: {message}", file=sys.stderr)
        sys.exit(1)
    if approved is None:  # seed approves or raises: a bug if reached
        message = (f"the seed left {paths.supply_chain_ledger(TARGET)} with no approved "
                   f"digest for Caddy; it keeps running its current image")
        log_error(COMPONENT, message, paths)
        print(f"ERROR: {message}", file=sys.stderr)
        sys.exit(1)
    done = (f"Caddy runs {approved.digest} (approved by {approved.how}): "
            f"{override_path(paths)}")
    log_operation(COMPONENT, done, paths)
    print(done)
