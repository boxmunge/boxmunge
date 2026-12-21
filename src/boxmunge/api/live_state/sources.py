# SPDX-License-Identifier: Apache-2.0
"""What the collector reads: one loader per section, and the cheap stat
tokens that say when a loader must run again.

A token is the mtime_ns of the directories (and a few files) the section's
data lives in. Every writer of those files replaces them by rename, which
changes the directory's mtime, so an unchanged token means unchanged data
(the collector's slow safety pass covers anything else, such as a job whose
worker died). A missing path counts as 0; any other stat failure makes a
token that never matches, so the section reloads rather than goes stale.
"""
from __future__ import annotations

import os
import re
from typing import Any

from boxmunge.paths import BoxPaths

_PROJECT = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
# jobs.list returns at most this many, box-wide or for one project.
JOBS_KEPT = 200


class _Unreadable:
    """A token part that never equals another: reload."""

    def __eq__(self, other: object) -> bool:
        return False

    __hash__ = None  # type: ignore[assignment]


def _mtime(path: Any) -> Any:
    try:
        return os.stat(path).st_mtime_ns
    except FileNotFoundError:
        return 0
    except OSError:
        return _Unreadable()


def jobs_token(paths: BoxPaths) -> tuple[Any, ...]:
    return (_mtime(paths.jobs_dir), _mtime(paths.jobs_queue))


def status_token(paths: BoxPaths) -> tuple[Any, ...]:
    """Every directory status rows are read from: box state, and per project
    its directory (manifest, markers), .releases (install transaction) and
    the staged slot."""
    supply = paths.supply_chain_dir
    box = tuple(_mtime(path) for path in (
        paths.projects, paths.health_state, paths.deploy_state, paths.state / "autofix",
        paths.state / "projects.txt", paths.config / "plugins.yml", paths.config_file, supply, supply / "ledger",
        supply / "decisions", supply / "inflight"))
    try:
        names = sorted(entry.name for entry in os.scandir(paths.projects)
                       if _PROJECT.fullmatch(entry.name))
    except FileNotFoundError:
        names = []
    except OSError:
        return (*box, _Unreadable())
    projects = tuple((name, _mtime(paths.projects / name), _mtime(paths.projects / name / ".releases"),
                      _mtime(paths.projects / name / ".releases" / "staged")) for name in names)
    return (*box, projects)


def load_status(paths: BoxPaths) -> dict[str, Any]:
    """status.get's full answer, as its handler builds it live."""
    from boxmunge.api.actions.status import status_rows
    return {"projects": status_rows(paths)}


def load_jobs(paths: BoxPaths, host: Any, result_schemas: Any) -> dict[str, Any]:
    """Every job, newest first, as jobs.list shows them (unfiltered)."""
    from boxmunge.api.actions.jobs import wire_job
    from boxmunge.api.jobs import JobStore
    from boxmunge.api.worker_identity import PROC
    listing = JobStore(paths, result_schemas=result_schemas,
                       proc=getattr(host, "job_proc", PROC)).recent(limit=None)
    return {"jobs": [wire_job(job) for job in newest(listing.jobs)], "unreadable": listing.unreadable}


def newest(jobs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The jobs any jobs.list answer can show (newest first): the newest
    JOBS_KEPT box-wide plus the newest JOBS_KEPT of each project."""
    per_project: dict[Any, int] = {}
    kept = []
    for index, job in enumerate(jobs):
        seen = per_project.get(job["project"], 0)
        per_project[job["project"]] = seen + 1
        if index < JOBS_KEPT or seen < JOBS_KEPT:
            kept.append(job)
    return kept
