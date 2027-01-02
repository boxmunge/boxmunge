# SPDX-License-Identifier: Apache-2.0
"""Clear, once per box, the build cache projects left in Docker's own builder.

Until 0.12.6 projects were built with the daemon's builder (buildx's
`default`), whose cache can hold tens of GB. They now build on a builder
each (project_builder), so nothing uses that cache again. Two things still
do use the builder: the platform's own two small images (system/ and gate/,
built by `docker compose up --build`), and any `docker build` the owner runs
by hand. Their records cannot be told from a project's, so the cut is by
age: only records not used for UNUSED_FOR go. A build layer in recent use
stays, and losing an older one costs one slower build, never data.

A box that comes straight from before 0.12.6 has project cache only days
old. So the prune runs nightly until one succeeds UNUSED_FOR after the first
night, when everything from before the upgrade is old enough, and then
never again. Without `--all`, layers an image on the box still has and
BuildKit's own records are left alone.

Run by the nightly container-update, as root, outside upgrade probation. The
record is root's (upgrade-root/old-build-cache.json).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from boxmunge.docker_run import DockerError, run
from boxmunge.root_record import RecordError, read_json, write_json

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

UNUSED_FOR = timedelta(days=7)
RECORD = "old-build-cache.json"
_WHAT = "the old build cache record"
_TIMEOUT = 1800


def _first_night(record: dict, path) -> datetime:
    try:
        first = datetime.fromisoformat(record["first_night"])
        if first.tzinfo is None:
            raise ValueError("no time zone")
    except (KeyError, TypeError, ValueError) as e:
        raise RecordError(f"{path} has no usable first_night ({e}); remove the file to start "
                          "the week again") from e
    return first


def _total(output: str) -> str | None:
    totals = [line.split(":", 1)[1].strip() for line in output.splitlines()
              if line.startswith("Total:")]
    return totals[-1] if totals else None


def _freed(output: str) -> str:
    return _total(output) or "an amount Docker did not report"


def _left(paths: BoxPaths) -> str:
    """What the builder's cache still holds, for the last night's message.
    The clean-up is done either way: a failure to read it is said, not raised."""
    try:
        total = _total(run(["docker", "buildx", "du", "--builder", "default"],
                           capture=True, timeout=_TIMEOUT).stdout)
    except (DockerError, OSError) as e:
        return f"; the amount left could not be read ({e})"
    return f"; the cache still holds {total}" if total else "; the amount left could not be read"


def prune_old_build_cache(paths: BoxPaths, *, now: datetime | None = None) -> str | None:
    """Prune, unless this box is done; what it did, or None. Raises
    DockerError, RecordError or OSError with nothing marked as done."""
    now = now or datetime.now(timezone.utc)
    path = paths.upgrade_root / RECORD
    record = read_json(paths, path, _WHAT)
    if record.get("done"):
        return None
    if not record:
        record = {"first_night": now.isoformat(), "done": False}
        write_json(paths, path, record, _WHAT)
    last = now - _first_night(record, path) >= UNUSED_FOR
    hours = int(UNUSED_FOR.total_seconds() // 3600)
    result = run(["docker", "buildx", "prune", "--builder", "default", "--force",
                  "--filter", f"until={hours}h"], capture=True, timeout=_TIMEOUT)
    if last:
        write_json(paths, path, {**record, "done": True}, _WHAT)
    return (f"Old build cache: freed {_freed(result.stdout)} not used for {UNUSED_FOR.days} days "
            f"in Docker's own builder"
            + (f"; done, this does not run again{_left(paths)}" if last else ""))
