# SPDX-License-Identifier: Apache-2.0
"""What a release records about how it came to run: who asked, how it went.

The deploy state keeps this beside `deployed_at` as `meta`, and the history
entry a later switch pushes keeps it with the release. Every field is
additive: a record from before these existed has no `meta` and still loads.

  by        the principal id that asked for it: a name, never a credential.
            The owner's runs from the deploy shell or the CLI are `operator:ssh`
            or `operator:supervisor`, the MCP server's `agent:mcp(x)`, a timer's
            `timer:unit`. The action API gives its own caller's id. A project
            key's release has the key's principal id, from its release pin,
            whichever of these routes ran it. None when nobody is named.
  via       the component that ran it: deploy, promote, rollback, ...
  outcome   "deployed", or "failed" when the release started but did not pass
            its checks.
  duration_s  seconds from the start of the switch to the end of the checks.
  change    the commit subject, for a git project; None for a bundle.
  commit    the full commit SHA, for a git project; None for a bundle.
"""
from __future__ import annotations

import time
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from contextvars import ContextVar
from typing import Any

from boxmunge.fs_walk import running_as_root
from boxmunge.git_slot import GitRefError, commit_subject, is_full_sha
from boxmunge.log import log_warning
from boxmunge.paths import BoxPaths
from boxmunge.release_pin import requester

OUTCOMES = ("deployed", "failed")
_BY: ContextVar[str | None] = ContextVar("release_requested_by", default=None)


@contextmanager
def attributed(principal_id: str) -> Iterator[None]:
    """Releases switched inside this block name `principal_id` as who asked."""
    token = _BY.set(principal_id)
    try:
        yield
    finally:
        _BY.reset(token)


def owner() -> AbstractContextManager[None]:
    """The owner at the deploy shell or CLI: the operator route job_cmd uses.
    The ids here are the api Principal.id forms (a test pins them); the API
    package itself is not imported outside its frontends."""
    return attributed(f"operator:{'supervisor' if running_as_root() else 'ssh'}")


def agent(client: str = "mcp-serve") -> AbstractContextManager[None]:
    """An agent over MCP, named as action_call names it."""
    return attributed(f"agent:mcp({client})")


def automatic(unit: str) -> AbstractContextManager[None]:
    """A systemd timer's run (the principal kind that names a unit)."""
    return attributed(f"timer:{unit}")


def commit_info(paths: BoxPaths, project: str, ref: str, component: str) -> tuple[str | None, str | None]:
    """(commit, subject) of a git project's release `ref`; (None, None) for a
    bundle. Read before the switch, so recording it afterwards runs no git. A
    subject that cannot be read is logged and left out: it is a convenience."""
    repo = paths.project_dir(project) / "repo"
    if not (is_full_sha(ref) and repo.is_dir()):
        return None, None
    try:
        return ref, commit_subject(repo, ref)
    except (GitRefError, OSError) as e:
        log_warning(component, f"No commit subject recorded for {ref}: {e}", paths, project=project)
        return ref, None


def build(component: str, rc: int, started: float | None, info: tuple[str | None, str | None] = (None, None)) -> dict[str, Any]:
    """The meta of a switch that ended with exit code `rc`, begun at the
    monotonic time `started` (None: not timed), for the `info` of commit_info.
    A release pin's requester comes before the caller's own attribution."""
    commit, change = info
    return {"by": requester() or _BY.get(), "via": component, "outcome": "deployed" if rc == 0 else "failed",
            "duration_s": None if started is None else max(0, round(time.monotonic() - started)),
            "change": change, "commit": commit}


def view(meta: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """A recorded meta as the API shows it; None for a record without one."""
    if meta is None:
        return None
    return {"by": meta.get("by"), "via": meta["via"], "outcome": meta["outcome"],
            "duration_s": meta.get("duration_s"), "change": meta.get("change"),
            "commit": meta.get("commit")}
