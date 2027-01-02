# SPDX-License-Identifier: Apache-2.0
"""Whose session this is: the enrolled key that opened it, and what that key may do now.

sshd names the key in the file SSH_USER_AUTH points at (ExposeAuthInfo). A caller
could point the variable anywhere, so the file is read as untrusted input and only
a public key that is enrolled and in force makes a session. Everything else is
refused, with what to do. Nothing falls back to the owner.

An identity is a snapshot. Resolve it again for every command, and never keep it.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING

from boxmunge.access import store
from boxmunge.access.ids import PublicKey, parse_public_key
from boxmunge.access.schema import AgentPrincipal, OwnerPrincipal, PresetGrant
from boxmunge.access.view import AccessView
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import running_as_root

if TYPE_CHECKING:
    from boxmunge.api.principal import Principal

AUTH_VARIABLE = "SSH_USER_AUTH"
AUTH_MAX_BYTES = 16 * 1024
RECONNECT = ("This connection does not say which key opened it, as one from before the last upgrade cannot. Close it "
             "and connect again. With connection sharing, close the shared connection too: ssh -O exit HOST")


class SessionRefused(Exception):
    """No identity, so no session. The text is shown to the caller."""


@dataclass(frozen=True)
class SessionIdentity:
    principal: str
    principal_type: str                        # "owner" or "project-agent"
    credential: str | None                     # None on the supervisor route only
    via: str                                   # "ssh", "mcp" or "supervisor"
    label: str
    client: str | None                         # the MCP client's own name; a label, never a decision
    grants: tuple[PresetGrant, ...]            # in force when resolved; () for the owner
    projects: Mapping[str, str]                # project name -> pj_ id, for those grants
    expires_at: str | None

    @property
    def is_owner(self) -> bool:
        return self.principal_type == OwnerPrincipal.TYPE

    def grant_for(self, project: str) -> PresetGrant | None:
        id = self.projects.get(project)
        return next((grant for grant in self.grants if grant.project == id), None)

    def principal_for_api(self) -> Principal:
        from boxmunge.api.principal import Principal
        if self.is_owner:
            return Principal.owner(self.principal, self.via, self.credential, client=self.client)
        return Principal.project_agent(self.principal, self.via, self.credential, self.grants, client=self.client)


def _session_key(environ: Mapping[str, str]) -> PublicKey:
    """The one public key sshd says opened this session."""
    name = environ.get(AUTH_VARIABLE)
    if not name:
        raise SessionRefused(RECONNECT)
    try:
        if not os.path.isabs(name):
            raise ValueError("it is not an absolute path")
        with os.fdopen(open_regular_nofollow(Path(name), os.O_RDONLY), "rb") as stream:
            if os.fstat(stream.fileno()).st_uid != os.geteuid():
                raise ValueError("it belongs to another user")
            data = stream.read(AUTH_MAX_BYTES + 1)
        if len(data) > AUTH_MAX_BYTES:
            raise ValueError(f"it is over {AUTH_MAX_BYTES} bytes")
        lines = data.decode("ascii").splitlines()
        words = lines[0].split(" ") if len(lines) == 1 else []
        if len(words) != 3 or words[0] != "publickey":
            raise ValueError("it does not name exactly one public key")
        return parse_public_key(words[1], words[2], "the session's key")
    except (OSError, ValueError) as exc:
        raise SessionRefused(f"The key that opened this session cannot be told from {name} ({AUTH_VARIABLE}): {exc}. "
                             "Close the connection and connect again.") from exc


def _load(paths) -> AccessView:
    try:
        return store.load_view(paths)
    except (OSError, ValueError) as exc:
        check = "" if "sudo " in str(exc) else f" Check it with: {store.VERIFY_COMMAND}"
        raise SessionRefused(f"Sessions of deploy are refused until the access file can be read: {exc}{check} "
                             "Use the supervisor account for that.") from exc


def _refuse(view: AccessView, why: str, *ids: str) -> SessionRefused:
    return SessionRefused("\n".join([why, *(line for line in view.access.notices if any(id in line for id in ids))]))


def resolve_session(paths, environ: Mapping[str, str], now: datetime, *, via: str = "ssh",
                    client: str | None = None) -> SessionIdentity:
    """The identity of the SSH session *environ* belongs to, as things stand at *now*."""
    if via not in ("ssh", "mcp"):
        raise ValueError(f"A session cannot come in through {via!r}.")
    key, view = _session_key(environ), _load(paths)
    access = view.access
    held = view.credential_for_key(key.fingerprint)
    if held is None:
        ended = view.newest_for_key(key.fingerprint, key.line)
        raise SessionRefused(
            f"This key was revoked at {ended.revoked_at}: {ended.reason}" if ended else
            f"This key is not enrolled ({key.fingerprint}). The owner can add it with: access add")
    row = access.credentials.get(held)
    principal = row.principal if row else held
    if why := view.credential_refusal(held, now):
        raise _refuse(view, f"This key cannot be used: {why}", held, principal)
    who = access.principals[principal]
    if principal == access.owner:
        grants = ()
    elif isinstance(who, AgentPrincipal):
        try:
            grants = view.grants_for(principal, now)
        except ValueError as exc:
            raise _refuse(view, f"This key cannot be used: {exc}", held, principal) from exc
    else:
        raise _refuse(view, f"This key cannot be used: {who.TYPE} {who.label} has no sessions.", held, principal)
    names = {row.id: name for name, row in access.projects.items()}
    return SessionIdentity(principal, who.TYPE, held, via, row.label, client, grants,
                           MappingProxyType({names[grant.project]: grant.project for grant in grants}),
                           row.expires_at)


def supervisor_session(paths) -> SessionIdentity:
    """The owner, as root on the supervisor's route. It has no key of its own."""
    if not running_as_root():
        raise SessionRefused("Only root can use the supervisor's route. Run it with: sudo boxmunge-server")
    access = _load(paths).access
    return SessionIdentity(access.owner, OwnerPrincipal.TYPE, None, "supervisor", "supervisor", None, (),
                           MappingProxyType({}), None)
