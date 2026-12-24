# SPDX-License-Identifier: Apache-2.0
"""access whoami: the key that opened this session, and what it may do now."""
from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING, Any

from boxmunge.access import caller, store
from boxmunge.access.session import SessionRefused
from boxmunge.commands.argv import parse_args
from boxmunge.terminal_text import escape_controls

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.paths import BoxPaths

COMMAND = "access"
WHAT_A_PRESET_COVERS = {
    "observe": "read the project's state and logs",
    "maintain": "read, release, back up and maintain the project, and use its secrets",
}
SCOPED = ("A project key is scoped for every request the key makes: the restricted shell, MCP and the action API "
          "each check its project on the server. It cannot run a host hook, change the project's governed policy, "
          "or act on another project, even if it names one.")
SECRETS = "Each time this key reads a secret, or tries to, the box's audit log records who, which secret and when."
OWNER = "This key is the owner's: every project, and the box itself."
SUPERVISOR = "This is the supervisor's route: the owner, as root, without a key."


def describe(session: SessionIdentity, notices: list[str]) -> dict[str, Any]:
    """What `--json` prints."""
    return {
        "principal": session.principal, "type": session.principal_type, "credential": session.credential,
        "label": session.label, "via": session.via, "expires_at": session.expires_at,
        "projects": [{"name": name, "id": id, "preset": grant.preset, "expires_at": grant.expires_at}
                     for name, id in sorted(session.projects.items())
                     if (grant := session.grant_for(name)) is not None],
        "notices": notices,
    }


def _notices(session: SessionIdentity, paths: BoxPaths) -> list[str]:
    """The access file's notes about this key: a newer boxmunge wrote part of it."""
    ids = [id for id in (session.credential, session.principal, *(grant.id for grant in session.grants)) if id]
    return [note for note in store.load_view(paths).access.notices if any(id in note for id in ids)]


def _lines(session: SessionIdentity, seen: dict[str, Any]) -> list[str]:
    lines = [f"principal:   {seen['principal']}", f"credential:  {seen['credential'] or '-'}  {seen['label']}",
             f"expires:     {seen['expires_at'] or 'never'}"]
    if session.is_owner:
        lines += ["", OWNER if session.credential else SUPERVISOR]
    else:
        lines += ["", "projects:" if seen["projects"] else "projects:    none in force"]
        lines += [f"  {row['name']}: {row['preset']} ({WHAT_A_PRESET_COVERS[row['preset']]})"
                  + (f", until {row['expires_at']}" if row["expires_at"] else "") for row in seen["projects"]]
        lines += ["", SCOPED, SECRETS]
    return lines + [f"NOTE: {note}" for note in seen["notices"]]


def run_whoami(args: list[str], paths: BoxPaths) -> int:
    parsed = parse_args(COMMAND, args, flags={"--json"}, max_positional=0)
    try:
        session = caller.calling_session(paths)
        seen = describe(session, _notices(session, paths))
    except (SessionRefused, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(seen, indent=2) if parsed.has("--json")
          else "\n".join(escape_controls(line) for line in _lines(session, seen)))
    return 0
