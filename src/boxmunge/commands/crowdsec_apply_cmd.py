# SPDX-License-Identifier: Apache-2.0
"""_crowdsec-apply: make CrowdSec follow boxmunge.yml's `crowdsec` block and
boxmunge's 401/403 tuning (crowdsec_policy). install.sh runs it on every
install and upgrade; an operator runs it after editing the block. Root only:
it writes CrowdSec's configuration and reloads it."""
from __future__ import annotations

import sys

from boxmunge import crowdsec_policy
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths

COMMAND = "_crowdsec-apply"
COMPONENT = "crowdsec-policy"


def cmd_crowdsec_apply(args: list[str]) -> None:
    from boxmunge.commands.argv import parse_args
    parse_args(COMMAND, args)
    if not running_as_root():
        print(f"ERROR: {COMMAND} writes CrowdSec's configuration. Run: "
              f"sudo boxmunge-server {COMMAND}", file=sys.stderr)
        sys.exit(1)
    paths = BoxPaths()
    try:
        changed = crowdsec_policy.apply(paths)
    except crowdsec_policy.CrowdsecPolicyError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        log_error(COMPONENT, str(e), paths)
        sys.exit(1)
    if changed:
        message = f"CrowdSec policy applied: {' and '.join(changed)}"
        log_operation(COMPONENT, message, paths)
        print(message)
    else:
        print("CrowdSec policy already applied.")
