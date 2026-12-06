# SPDX-License-Identifier: Apache-2.0
"""Server commands that need a terminal here: those that print their plan and
ask 'Proceed? [y/N]' before they act (the server's commands/confirm.py), and
full-screen ones (the console).

ssh gives a remote command no terminal unless asked to (-t), and the server
refuses to ask without one, so without --yes such a command could never
succeed. At a terminal here, ssh -t lets the server show its plan and ask.
With no terminal on stdin here nobody can answer either, so the command is
refused before anything is sent, naming --yes.
"""

from __future__ import annotations

import sys

from boxmunge_cli.exitcodes import USAGE, CliExit

# Commands that ask whenever --yes is absent. `resume --no-start` hands the
# pause to a deploy without asking; `inbox` asks only for `inbox clean`.
_ASKING = frozenset({"rollback", "pause", "resume", "recover", "restore", "project-delete"})

# Full-screen commands: they need a terminal on stdin and stdout, always.
INTERACTIVE = frozenset({"console"})


def have_terminal() -> bool:
    """Whether a person can answer here: stdin is a terminal. stdout may be
    a pipe (`boxmunge rollback | tee log`): ssh -t still gives the server a
    pty when stdin is a terminal, and the plan and prompt reach the pipe."""
    return sys.stdin is not None and sys.stdin.isatty()  # None: stdin was closed


def asks(command: str, args: list[str] | tuple[str, ...]) -> bool:
    """Whether the server command would ask before acting."""
    if any(a in ("--yes", "-h", "--help") for a in args):
        return False
    if command == "inbox":
        return bool(args) and args[0] == "clean"
    if command == "resume" and "--no-start" in args:
        return False
    return command in _ASKING


def is_interactive(command: str, args: list[str] | tuple[str, ...]) -> bool:
    """Whether the server command is a full-screen program (help is not)."""
    return command in INTERACTIVE and not any(a in ("-h", "--help") for a in args)


def have_screen() -> bool:
    """Whether a full-screen program can run here: stdin and stdout are terminals."""
    return have_terminal() and sys.stdout is not None and sys.stdout.isatty()


def needs_terminal(command: str, args: list[str] | tuple[str, ...], shown: str) -> bool:
    """True when the command must run with ssh -t so the server can ask or
    draw. Raises CliExit (usage) when it needs a terminal and there is none
    here; `shown` is how the operator typed it, for the message."""
    if is_interactive(command, args):
        if have_screen():
            return True
        raise CliExit(USAGE, f"'{shown}' is a full-screen program and needs a terminal on "
                             f"both stdin and stdout, and there is none here. Nothing was "
                             f"sent. Run it again from a terminal.")
    if not asks(command, args):
        return False
    if have_terminal():
        return True
    raise CliExit(USAGE, f"'{shown}' asks 'Proceed? [y/N]' on the server, but there is no "
                         f"terminal here to answer it. Nothing was sent. To proceed, run "
                         f"it again with --yes added.")
