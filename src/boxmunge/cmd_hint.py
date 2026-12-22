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

DEPLOY_SHELL_ENV = "BOXMUNGE_DEPLOY_SHELL"


def mark_deploy_shell() -> None:
    os.environ[DEPLOY_SHELL_ENV] = "1"


def cmd_hint(command: str) -> str:
    """`command` as the reader of this process types it."""
    return command if os.environ.get(DEPLOY_SHELL_ENV) == "1" else f"boxmunge {command}"
