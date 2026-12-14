# SPDX-License-Identifier: Apache-2.0
"""The y/N confirmation a command asks before it changes anything.

Over ssh without a terminal (`ssh deploy@box pause myapp`) nobody can
answer: input() raises EOFError when stdin is closed and waits forever
when it is open. Such a run is refused, before anything changes, with a
message naming --yes. MCP tools pass yes themselves and never get here.
"""
from __future__ import annotations

import select
import sys


def confirm(command: str, *, retry: str = "run the same command again with --yes added",
            timeout: float | None = None) -> bool:
    """Ask "Proceed? [y/N]" for `command`. False, after saying why, when the
    operator declines or when stdin is not a terminal; the caller then
    returns without acting. `retry` is how to proceed without a terminal,
    for a command that takes no --yes. `timeout` bounds a terminal prompt in
    seconds; nonterminal input is always refused without waiting."""
    if sys.stdin is None or not sys.stdin.isatty():
        print(f"ERROR: '{command}' asks 'Proceed? [y/N]', but stdin is not a terminal, "
              f"so nobody can answer (ssh runs a command without one unless given -t). "
              f"Nothing was changed. To proceed, {retry}.", file=sys.stderr)
        return False
    prompt = "\nProceed? [y/N] "
    if timeout is not None:
        print(prompt, end="", flush=True)
        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        if not ready:
            print(f"\nNot confirmed within {timeout / 60:g} minutes; nothing was built.")
            return False
        prompt = ""
    try:
        answer = input(prompt)
    except EOFError:
        print()
        answer = ""
    if answer.lower() != "y":
        print("Aborted.")
        return False
    return True


def _no_terminal(command: str, retry: str) -> None:
    print(f"ERROR: '{command}' asks for values, but stdin is not a terminal, so nobody can "
          f"answer. Nothing was changed. To proceed, {retry}.", file=sys.stderr)


def ask(command: str, question: str, *, retry: str, default: str | None = None) -> str | None:
    """A line typed at the terminal for `question`, stripped; `default`
    when left empty (shown in brackets). None, after saying why, when stdin
    is not a terminal or is closed: the caller then changes nothing."""
    if sys.stdin is None or not sys.stdin.isatty():
        _no_terminal(command, retry)
        return None
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{question}{suffix}: ").strip()
    except EOFError:
        print()
        print("Aborted.")
        return None
    return answer or default or ""


def ask_secret(command: str, question: str, *, retry: str) -> str | None:
    """A secret typed at the terminal without echo. None, after saying why,
    when stdin is not a terminal: a secret is never read from argv."""
    if sys.stdin is None or not sys.stdin.isatty():
        _no_terminal(command, retry)
        return None
    import getpass
    try:
        return getpass.getpass(f"{question} (not shown): ")
    except EOFError:
        print()
        print("Aborted.")
        return None
