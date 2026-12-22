# SPDX-License-Identifier: Apache-2.0
"""Command text that matches the surface it is shown on.

The deploy shell takes `resume X`; a person on SSH as another user, a root
job's log, an alert and the docs say `boxmunge resume X`. The shell marks
itself once at start (shell.main); text built after that renders bare.
The shell runs most commands as child processes, so the mark is an
environment variable, which the children inherit. The shell sets it after
its own environment sanitising; it never crosses sudo (nothing in the shell
path uses sudo, and a person's own `sudo boxmunge-server` is not the shell).
"""
import os
import re

DEPLOY_SHELL_ENV = "BOXMUNGE_DEPLOY_SHELL"


def mark_deploy_shell() -> None:
    os.environ[DEPLOY_SHELL_ENV] = "1"


def cmd_hint(command: str) -> str:
    """`command` as the reader of this process types it."""
    return command if os.environ.get(DEPLOY_SHELL_ENV) == "1" else f"boxmunge {command}"


_PREFIXED = re.compile(r"(?m)^(Usage: |\s+)boxmunge (?=[a-z])|`boxmunge (?=[a-z])")


def surface_text(text: str) -> str:
    """Fixed help text written with the `boxmunge ` prefix, as the reader of
    this process types it (usage lines and `boxmunge x` in backticks)."""
    if os.environ.get(DEPLOY_SHELL_ENV) != "1":
        return text
    return _PREFIXED.sub(lambda m: "`" if m.group(0).startswith("`") else m.group(1), text)
