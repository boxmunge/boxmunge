# SPDX-License-Identifier: Apache-2.0
"""access: who has access to this box, for a key holder, the owner and the supervisor.

`VERBS` maps each verb to a function that takes its arguments and the paths. It
parses them before it does anything else. Returning a text means it failed.
"""
from __future__ import annotations

import sys
from typing import Callable

from boxmunge.access_client import AccessCallError
from boxmunge.api.audit import AuditError
from boxmunge.commands import access_issue_cmd, access_requests_cmd, access_verify_cmd
from boxmunge.commands.argv import usage_error
from boxmunge.lock_file import LockBusy
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError

COMMAND = "access"

VERBS: dict[str, Callable[[list[str], BoxPaths], str | None]] = {
    **access_requests_cmd.VERBS,
    **access_issue_cmd.VERBS,
    **access_verify_cmd.VERBS,
}
ROOT_VERBS = frozenset(access_verify_cmd.VERBS)


def cmd_access(args: list[str]) -> None:
    if not args or args[0] not in VERBS:
        usage_error(COMMAND, f"unknown verb {args[0]!r}" if args else "name a verb")
    try:
        problem = VERBS[args[0]](args[1:], BoxPaths())
    except (LockBusy, TimeoutError):
        problem = "another change to who has access is under way. Try again in a moment."
    except (OSError, ValueError, StateError, AuditError, AccessCallError) as exc:
        problem = str(exc)
    if problem is not None:
        print(f"ERROR: {problem}", file=sys.stderr)
        sys.exit(1)
