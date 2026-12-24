# SPDX-License-Identifier: Apache-2.0
"""access add | revoke: the owner's own changes, in force at once."""
from __future__ import annotations

from boxmunge import access_client
from boxmunge.access.authority import require_owner
from boxmunge.commands.access_requests_cmd import key_values, options_given, preset_values
from boxmunge.commands.argv import parse_args, usage_error

COMMAND = "access"
NO_REASON = "no reason given"


def add(args: list[str], paths) -> str | None:
    parsed = parse_args(COMMAND, args, flags={"--observe", "--reinstate"}, min_positional=1, max_positional=1,
                        options={"--label", "--public-key", "--expires"})
    if missing := {"--label", "--public-key"} - parsed.options.keys():
        usage_error(COMMAND, f"access add needs {', '.join(sorted(missing))}. The boxmunge client on your own "
                             "machine also takes --new, and makes the key there")
    actor = access_client.caller(paths)
    require_owner(actor, "add a key")
    given = options_given(parsed)
    values = preset_values(parsed.positional[0], given) | key_values(given)
    made = access_client.issue(paths, actor, values, reinstate=parsed.has("--reinstate"))
    print(f"Added key {made['credential']}: {values['preset']} on {values['project']}"
          + (f", until {values['expires_at']}." if values["expires_at"] else ".")
          + f"\nTo end it: access revoke {made['credential']}")
    return made["problem"]


def revoke(args: list[str], paths) -> str | None:
    parsed = parse_args(COMMAND, args, min_positional=1, max_positional=1, options={"--reason"})
    actor = access_client.caller(paths)
    require_owner(actor, "revoke a key")
    reason = parsed.get("--reason")
    done = access_client.revoke(paths, actor, parsed.positional[0], NO_REASON if reason is None else reason)
    print(f"Revoked {', '.join(done['ended'])}. Commands and MCP calls with it are refused from now on.")
    return done["problem"]


VERBS = {"add": add, "revoke": revoke}
