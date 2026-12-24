# SPDX-License-Identifier: Apache-2.0
"""Who is acting, for a change to who has access.

The authority comes from the caller's credential as it stands in the access file
now, never from the account or the route it came through. A credential of the
owner acts as the owner; a project key acts for itself.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from boxmunge.access.ids import AccessFileError
from boxmunge.access.view import AccessView

SUPERVISOR = "supervisor"


@dataclass(frozen=True)
class Actor:
    principal: str
    credential: str | None                     # None on the supervisor's route only
    via: str
    owner: bool

    @property
    def supervisor(self) -> bool:
        return self.via == SUPERVISOR


def by_credential(view: AccessView, credential: str, now: datetime, *, via: str = "ssh") -> Actor:
    """The holder of this credential. AccessFileError when it may not be used now."""
    if why := view.credential_refusal(credential, now):
        raise AccessFileError(why)
    principal = view.access.credentials[credential].principal
    return Actor(principal, credential, via, principal == view.access.owner)


def still_valid(view: AccessView, actor: Actor, now: datetime) -> None:
    """Refuse an actor whose key ended after it was looked up. For use under a lock."""
    if actor.credential is not None:
        by_credential(view, actor.credential, now)


def supervisor(view: AccessView) -> Actor:
    """The owner by route. The caller has checked that it runs as root, and not through deploy's sudo rule."""
    return Actor(view.access.owner, None, SUPERVISOR, True)


def require_owner(actor: Actor, what: str) -> None:
    if not actor.owner:
        raise AccessFileError(f"Only the owner can {what}. Ask for access with: access request")
