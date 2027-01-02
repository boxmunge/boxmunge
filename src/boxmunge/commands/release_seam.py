# SPDX-License-Identifier: Apache-2.0
"""A project key's release command: checked by release_check, then run by the
core with what that check pinned.

This module is the only caller of commands/release_check.prepare, and nothing
starts unless that check answered.
"""
from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

from boxmunge.access import caller
from boxmunge.name_clash import full_error
from boxmunge.release_pin import SESSION_VAR

if TYPE_CHECKING:
    from boxmunge.access.session import SessionIdentity
    from boxmunge.paths import BoxPaths

RELEASE_FORMS = frozenset({"stage", "promote", "prod-deploy", "rollback"})


class ReleaseRefused(Exception):
    """Why the release may not run. The text is for the terminal."""


def _prepare() -> Callable[..., object]:
    from boxmunge.commands.release_check import prepare
    return prepare


def release_environment(paths: BoxPaths, form: str, project: str, args: list[str],
                        session: SessionIdentity) -> dict[str, str]:
    """The environment to run the core in, or ReleaseRefused."""
    try:
        prepared = _prepare()(paths, form, project, list(args), session)
        refusal, extra = prepared.refusal, prepared.env
        if refusal is not None and not isinstance(refusal, str):
            raise TypeError(f"its refusal is {type(refusal).__name__}, not text")
        if refusal is None and not (isinstance(extra, Mapping) and extra
                                    and all(isinstance(item, str) for pair in extra.items() for item in pair)):
            raise TypeError("it neither refused the release nor pinned it")
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - a release that was not checked does not run
        failed = f"the release check of {form} for {session.principal} failed: {type(exc).__name__}: "
        caller.log_for_owner(paths, f"{failed}{exc}", project=project)   # the project's keys read this line
        if full_error(exc) != str(exc):
            caller.log_for_owner(paths, f"{failed}{full_error(exc)}")
        raise ReleaseRefused(f"ERROR: {form} {project} refused: the release could not be checked. Nothing was "
                             "changed. Ask the box's owner to look at the box's log.") from exc
    if refusal is not None:
        raise ReleaseRefused(refusal)
    return {**os.environ, **extra, SESSION_VAR: "1"}
