# SPDX-License-Identifier: Apache-2.0
"""access whoami | request | requests: what any key may do, for itself.

Text that a key holder chose is printed in quotation marks, on one line and
without control characters (request_kinds.Quoted).
"""
from __future__ import annotations

import json
from typing import Any

from boxmunge import access_client
from boxmunge.access import approving, asking, request_kinds, store
from boxmunge.access.request_kinds import Quoted
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fs_walk import running_as_root

COMMAND = "access"
# What each kind of request takes besides its target.
_NEEDS = {"key": {"--label", "--public-key"}, "project": set(), "plugin": {"--project", "--level"}}
_TAKES = {"key": {"--observe", "--expires"}, "project": {"--observe", "--expires"}, "plugin": set()}


def whoami(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--json"})
    actor = access_client.caller(paths)
    seen = asking.whoami(store.load_view(paths), actor, store.now())
    if parsed.has("--json"):
        print(json.dumps(seen, indent=2))
        return
    who = "the supervisor account, which acts as the owner" if actor.supervisor else (
        "the owner" if actor.owner else f"project key holder {Quoted.of(seen['label'])}")
    print(f"You are {who}.")
    for holder in seen["holders"] or [seen]:
        print()
        _holder(holder, seen["key"])


def _end(row: dict[str, Any]) -> str:
    return f", until {row['expires_at']}" if row["expires_at"] else ""


def _holder(holder: dict[str, Any], mine: str | None) -> None:
    print(f"{holder['type'].replace('_', ' ')} {Quoted.of(holder['label'])}  {holder['principal']}")
    if holder["type"] == "owner":
        print("  projects: all")
    for grant in holder["projects"]:
        print(f"  project {grant['project']}: {grant['preset']}{_end(grant)}  {grant['id']}")
    for key in holder["keys"]:
        state = "" if key["usable"] else ", cannot be used"
        print(f"  key {Quoted.of(key['label'])}: {key['fingerprint']}{_end(key)}{state}  {key['id']}"
              + ("  (this one)" if key["id"] == mine else ""))


def request(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--observe"}, max_positional=2, options={
        "--label", "--public-key", "--expires", "--project", "--level"})
    if len(parsed.positional) != 2 or parsed.positional[0] not in _NEEDS:
        usage_error(COMMAND, "ask for one of: key <project>, project <project>, plugin <plugin>")
    change, target = parsed.positional
    given = {*parsed.flags, *parsed.options}
    if missing := _NEEDS[change] - given:
        usage_error(COMMAND, f"access request {change} needs {', '.join(sorted(missing))}")
    if extra := given - _NEEDS[change] - _TAKES[change]:
        usage_error(COMMAND, f"access request {change} does not take {', '.join(sorted(extra))}")
    if change == "plugin":
        values = {"plugin": target, "project": parsed.get("--project"), "level": parsed.get("--level")}
    else:
        values = preset_values(target, parsed)
        if change == "key":
            values |= key_values(parsed)
    row = access_client.request(paths, access_client.caller(paths), change, values)
    print(f"Request {row['id']}: {row['next']}")


def preset_values(project: str, parsed) -> dict[str, Any]:
    return {"project": project, "preset": "observe" if parsed.has("--observe") else "maintain",
            "expires_at": request_kinds.expiry(parsed.get("--expires"), store.now())}


def key_values(parsed) -> dict[str, Any]:
    return {"label": request_kinds.label(parsed.get("--label")),
            "public_key": request_kinds.public_key(parsed.get("--public-key")).line}


def requests(args: list[str], paths) -> None:
    parsed = parse_args(COMMAND, args, flags={"--json"})
    actor = access_client.caller(paths)
    if running_as_root():
        approving.settle(paths)
    rows = asking.seen(paths, actor)
    if parsed.has("--json"):
        print(json.dumps(rows, indent=2))
        return
    if not rows:
        print("There are no requests.")
    for row in rows:
        print(f"{row['id']}  {row['asked_at']}  {_change(row['change'])}\n  {row['next']}")


def _change(change: dict[str, Any]) -> str:
    if change["change"] == "plugin":
        return f"plugin {change['plugin']} on {change['project']}: {change['level']}"
    what = f"new key {Quoted.of(change['label'])}" if change["change"] == "key" else "access"
    return f"{what} to {change['project']}: {change['preset']}{_end(change)}"


VERBS = {"whoami": whoami, "request": request, "requests": requests}
