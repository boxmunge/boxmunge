# SPDX-License-Identifier: Apache-2.0
"""The deploy shell for whoever holds the key: who runs this command, and what
a project key's command may touch.

The shell opens the session again for every command and keeps nothing. The
owner's commands then run as they always have; a project key's go through
run_scoped, which runs nothing the check did not allow.
"""
from __future__ import annotations

import os
import subprocess
import sys
from typing import TYPE_CHECKING

from boxmunge.access import caller, command_scope, secret_audit
from boxmunge.access.command_scope import FILTERED, Call, ScopeRefused
from boxmunge.access.presets import PRESETS, UPLOAD
from boxmunge.access.session import SessionRefused
from boxmunge.commands.release_seam import RELEASE_FORMS, ReleaseRefused, release_environment
from boxmunge.name_clash import full_error
from boxmunge.release_pin import SESSION_VAR

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.paths import BoxPaths

NOT_CHECKED = "Nothing was run; your access could not be checked. Ask the box's owner to look at the box's log."


def _refuse(text: str) -> int:
    print(text if text.startswith("ERROR: ") else f"ERROR: {text}", file=sys.stderr)
    return 1


def open_session(paths: BoxPaths, command: str, args: list[str]) -> SessionIdentity | None:
    """Whoever runs this command, or None once the refusal is printed.

    Marks this process's environment, which every process it starts inherits.
    The client has no say: restrict_environment has dropped what it sent."""
    os.environ[SESSION_VAR] = "1"
    try:
        session = caller.calling_session(paths)
        if session.is_owner:
            del os.environ[SESSION_VAR]
        return session
    except SessionRefused as exc:
        _refuse(str(exc))
    except Exception as exc:  # noqa: BLE001 - no identity, so no session
        caller.log_for_owner(paths, f"the session could not be resolved: {type(exc).__name__}: {full_error(exc)}")
        _refuse(NOT_CHECKED)
    if command == secret_audit.COMMAND:
        secret_audit.record_no_session(paths, args, via="ssh")
    return None


def upload_refusal(session: SessionIdentity) -> str | None:
    """Why this session may not upload at all, or None. Which project a bundle
    is for is only known once it is here: reception checks that."""
    if session.is_owner or any(PRESETS[grant.preset].allows_command(UPLOAD) for grant in session.grants):
        return None
    return f"Your key's access does not cover an upload. See it with: {command_scope.WHOAMI}"


def checked(session: SessionIdentity, command: str, args: list[str], paths: BoxPaths) -> Call:
    """The call a project key may make, or ScopeRefused. A check that cannot
    finish is a refusal, and a refused secret command leaves an audit line."""
    try:
        try:
            return command_scope.check(session, command, args)
        except ScopeRefused:
            raise
        except Exception as exc:
            caller.log_for_owner(paths, f"the check of {command} for {session.principal} failed: "
                                 f"{type(exc).__name__}: {full_error(exc)}")
            raise ScopeRefused(NOT_CHECKED) from exc
    except ScopeRefused:
        if command == secret_audit.COMMAND:
            secret_audit.record_refusal(paths, session, args)
        raise


def run_scoped(session: SessionIdentity, command: str, args: list[str], paths: BoxPaths) -> int:
    """Run a project key's command, or print why not. Returns the exit code."""
    from boxmunge.commands.scoped_views import run_view
    try:
        call = checked(session, command, args, paths)
    except ScopeRefused as exc:
        return _refuse(str(exc))
    argv = ["boxmunge-server", command, *args]
    if call.wants_help:
        return subprocess.run(argv).returncode
    if call.form in RELEASE_FORMS:
        try:
            environment = release_environment(paths, call.form, call.project, args, session)
        except ReleaseRefused as exc:
            return _refuse(str(exc))
        return subprocess.run(argv, env=environment).returncode
    if call.kind == FILTERED:
        code = run_view(session, call, args, paths)
        if code is not None:
            return code
    if call.form in secret_audit.READS:
        try:
            return secret_audit.record_read(paths, session, args, lambda: subprocess.run(argv).returncode)
        except secret_audit.NotRecorded as exc:
            caller.log_for_owner(paths, f"{call.form} by {session.principal}: {type(exc).__name__}: {exc}")
            return _refuse(f"{call.form} did not finish: its line in the audit log could not be written.")
    return subprocess.run(argv).returncode
