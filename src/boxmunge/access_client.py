# SPDX-License-Identifier: Apache-2.0
"""Who is calling an access command, and how its change reaches root.

deploy's session says which credential it is. A change goes through sudo to
bin/boxmunge-access, which reads that credential again. The supervisor account
is already root, so its changes are made in this process.
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any

from boxmunge.access import granting, store
from boxmunge.access.authority import Actor, by_credential, supervisor
from boxmunge.fs_walk import running_as_root
from boxmunge.safe_text import line

HELPER = "boxmunge-access"
TIMEOUT_SECONDS = 60
MAX_BYTES = 4096                               # what the helper takes
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class AccessCallError(Exception):
    """The change was refused, or root could not be asked. The text is for the caller."""


def caller(paths) -> Actor:
    view = store.load_view(paths)
    if running_as_root():
        return supervisor(view)
    from boxmunge.access.session import SessionRefused, resolve_session
    now = store.now()
    try:
        session = resolve_session(paths, os.environ, now)
    except SessionRefused as exc:
        raise AccessCallError(str(exc)) from None
    return by_credential(view, session.credential, now, via=session.via)


def call(paths, verb: str, credential: str, values: dict[str, Any]) -> dict[str, Any]:
    """Ask root's helper for one change on behalf of *credential*."""
    data = json.dumps(values)
    if len(data) > MAX_BYTES:
        raise AccessCallError("That is too long to send. Use a shorter label, reason or key.")
    try:
        result = subprocess.run(["sudo", "-n", str(paths.bin / HELPER), verb, credential, data],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
                                check=False, env=dict(ENV))
    except subprocess.TimeoutExpired:
        raise AccessCallError(f"{HELPER} did not answer within {TIMEOUT_SECONDS} seconds. The change may still "
                              "have been made. Look with: access whoami, or access requests") from None
    except OSError as exc:
        raise AccessCallError(f"{HELPER} could not be run: {exc.strerror or exc}.") from None
    if result.returncode:
        said = [text for text in result.stderr.splitlines() if text.strip()]
        raise AccessCallError(line(said[-1], 1000).removeprefix("ERROR: ") if said else
                              f"{HELPER} ended with status {result.returncode} and said nothing.")
    try:
        answer = json.loads(result.stdout)
    except ValueError:
        answer = None
    if not isinstance(answer, dict):
        raise AccessCallError(f"{HELPER} gave an answer that cannot be read. Look with: access requests")
    return answer


def request(paths, actor: Actor, change: str, values: dict[str, Any]) -> dict[str, Any]:
    if actor.credential is None:
        raise AccessCallError("The supervisor needs no request. Use: access add, or plugin access add")
    return call(paths, "request", actor.credential, {"change": change, "values": values})


def issue(paths, actor: Actor, key: dict[str, Any], *, reinstate: bool) -> dict[str, Any]:
    if actor.credential is None:
        return granting.issue(paths, actor, key, reinstate=reinstate)
    return call(paths, "issue", actor.credential, {"key": key, "reinstate": reinstate})


def revoke(paths, actor: Actor, id: str, reason: str) -> dict[str, Any]:
    if actor.credential is None:
        return granting.revoke(paths, actor, id, reason)
    return call(paths, "revoke", actor.credential, {"id": id, "reason": reason})
