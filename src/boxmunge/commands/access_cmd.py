# SPDX-License-Identifier: Apache-2.0
"""access: whoami for any key, and the owner's steps for deploy's SSH keys, as root."""
from __future__ import annotations

import sys

from boxmunge.commands.access_whoami_cmd import run_whoami
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fs_walk import running_as_root
from boxmunge.paths import BoxPaths

COMMAND = "access"


def _import_keys(paths: BoxPaths) -> list[str]:
    from boxmunge.access.migration import import_owner_keys
    from boxmunge.access.store import migrated
    if not migrated(paths):
        raise ValueError("this box has not moved to the access file yet. The next upgrade imports these keys itself.")
    return import_owner_keys(paths)


def _render(paths: BoxPaths) -> list[str]:
    from boxmunge.access.keys_file import refresh
    refresh(paths)
    return ["The SSH keys of deploy are written from the access file."]


VERBS = {"import-keys": _import_keys, "render": _render}


# The deploy shell refuses these with the command to run instead.
ROOT_VERBS = frozenset(VERBS)


def cmd_access(args: list[str]) -> None:
    if args[:1] == ["whoami"]:
        sys.exit(run_whoami(args[1:], BoxPaths()))
    verb = parse_args(COMMAND, args, min_positional=1, max_positional=1).positional[0]
    if verb not in VERBS:
        usage_error(COMMAND, f"unknown verb {verb!r}")
    if not running_as_root():
        print(f"ERROR: {COMMAND} {verb} writes root's files. Run: sudo boxmunge-server {COMMAND} {verb}",
              file=sys.stderr)
        sys.exit(1)
    try:
        lines = VERBS[verb](BoxPaths())
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
    print("\n".join(lines))
