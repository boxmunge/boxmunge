# SPDX-License-Identifier: Apache-2.0
"""The audit line of a project key's secret command: who, which project, which
secret by name, the route and the outcome.

A line never holds a value. A name is written only when it is a valid secret
name, so a KEY=VALUE typed in its place is not, and the command line itself is
never written.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from boxmunge.access import caller
from boxmunge.paths import InvalidProjectName, validate_storage_project_name
from boxmunge.secrets import valid_key

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.paths import BoxPaths

COMMAND = "secrets"
READS = frozenset({"secrets get", "secrets list"})
_VERBS = ("list", "get", "set", "unset")
UNKNOWN = "unknown"
NOT_A_NAME = "not a secret name"


class NotRecorded(Exception):
    """The audit log took no line, so the read must not happen, or did not end well."""


def _action(args: list[str]) -> str:
    return f"secrets.{args[0]}" if args and args[0] in _VERBS else f"secrets.{UNKNOWN}"


def _params(args: list[str]) -> dict[str, Any]:
    """The project and the secret's name, each only in its own form."""
    params: dict[str, Any] = {}
    if not args or args[0] not in _VERBS:
        return params
    named = [arg for arg in args[1:] if not arg.startswith("-")]
    if "--host" in args:
        params["host"] = True
    elif named:
        project = named.pop(0)
        try:
            validate_storage_project_name(project)
        except InvalidProjectName:
            project = "not a project name"
        params["project"] = project
    if named:
        # `set` takes KEY=VALUE: what stands before the first = is its name.
        name = named[0].split("=", 1)[0] if args[0] == "set" else named[0]
        params["name"] = name if valid_key(name) else NOT_A_NAME
    return params


def _write(paths: BoxPaths, args: list[str], outcome: str, principal: str, *, message: str | None = None,
           projects: dict[str, str] | None = None, **session: str | None) -> None:
    from boxmunge.api.audit import AuditError, AuditLog, audit_record
    params = _params(args)
    name = params.get("project")
    project = {"id": projects[name], "name": name} if projects and name in projects else None
    try:
        AuditLog(paths.audit_log, create=False).append(audit_record(
            principal, _action(args), outcome, params=params, message=message, project=project, **session))
    except AuditError as exc:
        raise NotRecorded(str(exc)) from exc


def _of(session: SessionIdentity) -> dict[str, str | None]:
    return {"via": session.via, "credential": session.credential, "client": session.client}


def record_read(paths: BoxPaths, session: SessionIdentity, args: list[str], read: Callable[[], int]) -> int:
    """Run *read*, with a line before it and one with its outcome. A line that
    cannot be written raises, so nothing is read without one."""
    _write(paths, args, "accepted", session.principal, projects=dict(session.projects), **_of(session))
    outcome = "failed"
    try:
        code = read()
        outcome = "succeeded" if code == 0 else "failed"
        return code
    finally:
        _write(paths, args, outcome, session.principal, projects=dict(session.projects), **_of(session))


def record_refusal(paths: BoxPaths, session: SessionIdentity, args: list[str]) -> None:
    """A refused attempt. The refusal stands whether or not the line is
    written. The refusal's own text is not in it: that may quote an argument."""
    try:
        _write(paths, args, "refused", session.principal, message="the key's access does not cover it",
               projects=dict(session.projects), **_of(session))
    except Exception as exc:  # noqa: BLE001 - the attempt is refused already; say why it left no line
        caller.log_for_owner(paths, f"a refused {_action(args)} by {session.principal} has no audit line: "
                             f"{type(exc).__name__}: {exc}")


def record_no_session(paths: BoxPaths, args: list[str], *, via: str, client: str | None = None) -> None:
    """An attempt with a key that no longer opens a session (revoked, expired):
    named by its credential and principal where the access file still can."""
    from boxmunge.access import store
    from boxmunge.access.session import SessionRefused, _session_key
    try:
        key = _session_key(os.environ)
        view = store.load_view(paths)
        held = view.credential_for_key(key.fingerprint)
        ended = view.newest_for_key(key.fingerprint, key.line)
        credential = held or (ended.id if ended else None)
        row = view.access.credentials.get(credential) if credential else None
        if row is not None and row.principal == view.access.owner:
            return
        _write(paths, args, "refused", row.principal if row else f"key:{key.fingerprint}", via=via,
               credential=credential, client=client, message="the key opens no session")
    except SessionRefused:
        caller.log_for_owner(paths, f"a refused {_action(args)} came from a connection that names no key")
    except Exception as exc:  # noqa: BLE001 - refused already; say why it left no line
        caller.log_for_owner(paths, f"a refused {_action(args)} has no audit line: {type(exc).__name__}: {exc}")
