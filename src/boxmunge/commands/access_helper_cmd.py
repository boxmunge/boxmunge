# SPDX-License-Identifier: Apache-2.0
"""access-helper: root's side of bin/boxmunge-access, which deploy runs through sudo.

Three verbs: request, issue and revoke. The second word is the credential that
is calling, as deploy's shell found it, and the third is one JSON object with
what is asked. The credential is read again from the access file here, on every
call, and what it may do follows from its holder. No verb decides on a request.

root takes the shell's word for which credential is calling. It has no other
source: code that already runs as the deploy account could name the owner's.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Callable

from boxmunge.access import asking, granting, store
from boxmunge.access.authority import Actor, by_credential
from boxmunge.api.audit import AuditError
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fs_walk import running_as_root
from boxmunge.lock_file import LockBusy
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line
from boxmunge.state import StateError

COMMAND = "access-helper"
EXIT_BUSY = 75
MAX_BYTES = 4096


def _request(paths, actor: Actor, values: dict[str, Any]) -> dict[str, Any]:
    _exactly(values, {"change", "values"})
    return asking.ask(paths, actor, values["change"], values["values"])


def _issue(paths, actor: Actor, values: dict[str, Any]) -> dict[str, Any]:
    _exactly(values, {"key", "reinstate"})
    if type(values["reinstate"]) is not bool:
        raise ValueError("reinstate must be true or false.")
    return granting.issue(paths, actor, values["key"], reinstate=values["reinstate"])


def _revoke(paths, actor: Actor, values: dict[str, Any]) -> dict[str, Any]:
    _exactly(values, {"id", "reason"})
    return granting.revoke(paths, actor, values["id"], values["reason"])


VERBS: dict[str, Callable[[Any, Actor, dict[str, Any]], dict[str, Any]]] = {
    "request": _request, "issue": _issue, "revoke": _revoke}


def _exactly(values: dict[str, Any], names: set[str]) -> None:
    if set(values) != names:
        raise ValueError(f"The call needs exactly: {', '.join(sorted(names))}.")


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("The call names something twice.")
    return dict(pairs)


def run(paths, verb: str, credential: str, data: str) -> dict[str, Any]:
    if len(data) > MAX_BYTES:
        raise ValueError("The call is too long.")
    try:
        values = json.loads(data, object_pairs_hook=_once)
    except RecursionError:
        raise ValueError("The call is not a plain JSON object.") from None
    if not isinstance(values, dict):
        raise ValueError("The call is not a JSON object.")
    return VERBS[verb](paths, by_credential(store.load_view(paths), credential, store.now()), values)


def cmd_access_helper(args: list[str]) -> None:
    verb, credential, data = parse_args(COMMAND, args, min_positional=3, max_positional=3).positional
    if verb not in VERBS:
        usage_error(COMMAND, f"unknown verb {verb!r}")
    if not running_as_root():
        print(f"ERROR: {COMMAND} runs as root, through bin/boxmunge-access.", file=sys.stderr)
        sys.exit(1)
    try:
        print(json.dumps(run(BoxPaths(), verb, credential, data)))
    except (LockBusy, TimeoutError):
        print("ERROR: another change to who has access is under way. Try again in a moment.", file=sys.stderr)
        sys.exit(EXIT_BUSY)
    except (OSError, ValueError, StateError, AuditError) as exc:
        print(f"ERROR: {line(str(exc), 1000)}", file=sys.stderr)
        sys.exit(1)
