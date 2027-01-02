# SPDX-License-Identifier: Apache-2.0
"""Who is calling, asked again for every command and every MCP tool call.

calling_session() is the one place a command learns who runs it. Nothing keeps
its answer: the shell and the MCP server call it once per request, and a
command the shell started asks again for itself. There is no default identity:
when it cannot be told who is calling, it raises SessionRefused.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from boxmunge.access.session import AUTH_VARIABLE, SessionIdentity, resolve_session, supervisor_session
from boxmunge.cmd_hint import DEPLOY_SHELL_ENV
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_file_only
from boxmunge.release_pin import SESSION_VAR, requester

if TYPE_CHECKING:
    from boxmunge.api.principal import Principal
    from boxmunge.paths import BoxPaths

# The identity one MCP tool call was resolved to, while that call runs.
_ACTING: ContextVar[SessionIdentity | None] = ContextVar("boxmunge_acting_session", default=None)
# Whether the job this process runs was queued by a project key.
_KEY_JOB: ContextVar[bool] = ContextVar("boxmunge_project_key_job", default=False)
_CLIENT_MAX = 64


def calling_session(paths: BoxPaths) -> SessionIdentity:
    """Whoever runs this command: the MCP call's identity while one runs, the
    owner for root on the supervisor's route, else the key that opened this
    SSH session."""
    acting = _ACTING.get()
    if acting is not None:
        return acting
    if running_as_root():
        return supervisor_session(paths)
    return resolve_session(paths, os.environ, datetime.now(timezone.utc))


def mcp_session(paths: BoxPaths, client: str | None) -> SessionIdentity:
    """Whoever makes this MCP request. *client* is the client's own name."""
    if running_as_root():
        return supervisor_session(paths)
    return resolve_session(paths, os.environ, datetime.now(timezone.utc), via="mcp", client=client_label(client))


@contextmanager
def acting_as(session: SessionIdentity) -> Iterator[None]:
    """Run one MCP tool call as *session*, and forget it afterwards."""
    token = _ACTING.set(session)
    try:
        yield
    finally:
        _ACTING.reset(token)


def client_label(name: str | None) -> str | None:
    """An MCP client's name in the form a principal takes, or None when
    nothing of it is left. It is a label for the audit log, never a decision."""
    if not isinstance(name, str):
        return None
    label = re.sub(r"[^A-Za-z0-9._-]+", "-", name).lstrip("._-")[:_CLIENT_MAX]
    return label or None


def calling_principal(paths: BoxPaths) -> Principal:
    """The action API's principal for whoever is calling."""
    return calling_session(paths).principal_for_api()


def mcp_principal(paths: BoxPaths) -> Principal:
    """The principal of an MCP tool. Root serving MCP holds no key and is an
    agent there, not the supervisor."""
    from boxmunge.api.principal import SUPERVISOR_VIA, Principal
    session = calling_session(paths)
    return Principal.agent("mcp-serve") if session.via == SUPERVISOR_VIA else session.principal_for_api()


def log_for_owner(paths: BoxPaths, message: str, project: str | None = None) -> None:
    """An error for the box's log alone. The text may quote what the key that
    opened this session may not see, and stderr is that session's."""
    with log_file_only(paths):
        log_error("access", message, paths, project=project)


def is_deploy_session(environ: Mapping[str, str]) -> bool:
    """Whether someone's SSH session started this process: the deploy shell
    marked it, or sshd named its key. False only for the box's own timers."""
    return DEPLOY_SHELL_ENV in environ or AUTH_VARIABLE in environ


@contextmanager
def running_job_of(principal: Principal) -> Iterator[None]:
    """Run a queued job as *principal* asked for it. The worker is the box's own
    process, so the job's record is the only thing that names a project key."""
    from boxmunge.api.principal import PrincipalKind
    token = _KEY_JOB.set(principal.kind is PrincipalKind.PROJECT_AGENT)
    try:
        yield
    finally:
        _KEY_JOB.reset(token)


def for_project_key() -> bool:
    """Whether a project key asked for what this process is doing: the MCP
    call's identity while one runs, else the mark the deploy shell gives every
    process of a project key, the pin a release command holds instead of that
    mark (release_pin.from_environment), or the job being run. No answer depends
    on a key being named, so root and the box's own runs of a command are not a
    project key's."""
    acting = _ACTING.get()
    if acting is not None:
        return not acting.is_owner
    return SESSION_VAR in os.environ or requester() is not None or _KEY_JOB.get()


def key_project_refusal(paths: BoxPaths, form: str, project: str) -> str | None:
    """Why whoever is calling may not run *form* on *project*, or None. For
    code below the command check that reaches root on a project's behalf."""
    from boxmunge.access.command_scope import WHOAMI
    from boxmunge.access.presets import PRESETS
    session = calling_session(paths)
    if session.is_owner:
        return None
    grant = session.grant_for(project)
    if grant is not None and PRESETS[grant.preset].allows_command(form):
        return None
    return f"Your key may not run {form} on {project!r}. See its projects with: {WHOAMI}"
