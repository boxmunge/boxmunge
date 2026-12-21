# SPDX-License-Identifier: Apache-2.0
"""Command text that matches the surface it is shown on.

The deploy shell takes `resume X`; a person on SSH as another user, a root
job's log, an alert and the docs say `boxmunge resume X`. The shell marks
itself once at start (shell.main); text built after that renders bare.
"""
_in_deploy_shell = False


def mark_deploy_shell() -> None:
    global _in_deploy_shell
    _in_deploy_shell = True


def cmd_hint(command: str) -> str:
    """`command` as the reader of this process types it."""
    return command if _in_deploy_shell else f"boxmunge {command}"
