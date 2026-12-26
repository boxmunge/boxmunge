# SPDX-License-Identifier: Apache-2.0
"""When the identity service's containers are stopped on purpose, and nothing may start them.

Restore (identity_restore._swap) and an image switch (service.start) stop the three
containers themselves while boxmunge-idp.service stays enabled and active. Root's
heal (idp_heal) must not start them in that span, and must not start them after
one of those left them stopped on purpose:

- `held`: a root-only flock (upgrade-root/idp-maintenance.lock) taken for the whole
  stop-to-start span. `busy` is the heal's try-lock.
- the left-stopped marker (identity/left-stopped.json, root's 0600): written by every
  restore just before it replaces a store, so that a power cut half-way leaves every
  realm paused rather than serving a half-placed store; and by a switch that could not
  start the old image again. While the lock is held, the marker says nothing yet. It
  says which (`by`), why, and the owner's recovery. A restore marker also records its
  realm and the store schema the stopped service reads, so the restore that finishes it
  runs with the service down (it can't ask the service); it is cleared only by a
  restore that starts the service again; a switch marker by a start that
  succeeds (the unit's restart, which the marker's fix names). While a restore
  marker stands, service.start refuses: a boot must not serve a half-placed store.
"""
from __future__ import annotations

import fcntl
import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone

from boxmunge.fileutil import atomic_write_bytes, durable_unlink
from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.identity import host_paths
from boxmunge.lock_file import open_root_lock, root_lock
from boxmunge.state import StateError

LOCK_NAME = "idp-maintenance.lock"
MARKER_NAME = "left-stopped.json"
BY = ("restore", "switch")
MARKER_LIMIT = 64 * 1024


def lock_path(paths):
    return paths.upgrade_root / LOCK_NAME


def marker_path(paths):
    return host_paths.identity_root(paths) / MARKER_NAME


@contextmanager
def try_held(paths) -> Iterator[bool]:
    """Hold the lock if it is free now (yields True), else yield False at once: root's heal
    holds it through its whole decision, so no restore or switch starts in between."""
    fd = open_root_lock(paths, lock_path(paths))
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield False
        else:
            yield True
    finally:
        os.close(fd)


@contextmanager
def held(paths) -> Iterator[None]:
    """Hold the maintenance lock for a stop-to-start span (blocking)."""
    with root_lock(paths, lock_path(paths)):
        yield


def busy(paths) -> bool:
    """True when a restore or switch holds the lock now (never waits)."""
    with try_held(paths) as got:
        return not got


def mark_left_stopped(paths, by: str, why: str, fix: str, *, realm: str | None = None,
                      store_schema: int | None = None) -> None:
    """A restore's marker also records its realm and the store schema the stopped
    containers read (`health` said so before the stop): the restore that finishes it
    runs with the service down, so it can't ask again."""
    if by not in BY or (by == "restore") != (realm is not None and type(store_schema) is int and store_schema >= 0):
        raise ValueError(f"a {by!r} left-stopped marker with realm {realm!r}, store schema {store_schema!r}")
    doc = {"by": by, "why": why, "fix": fix, "realm": realm, "store_schema": store_schema,
           "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}
    atomic_write_bytes(marker_path(paths), (json.dumps(doc, indent=2) + "\n").encode(), 0o600,
                       (os.geteuid(), os.getegid()), refuse_link=True)


def left_stopped(paths) -> dict | None:
    """The marker, or None. Raises StateError for one that can't be read or isn't this shape."""
    path = marker_path(paths)
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if st.st_uid != os.geteuid() or st.st_mode & 0o022:
                raise ValueError("it must be root's and not writable by group or others")
            data = stream.read(MARKER_LIMIT + 1)
        if len(data) > MARKER_LIMIT:
            raise ValueError(f"it is larger than {MARKER_LIMIT} bytes")
        doc = json.loads(data)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as e:
        raise StateError(f"{path} can't be read ({e}); the identity service stays stopped until it can. Fix "
                         f"the file, or remove it once the service is fine to start.") from e
    # Exact on purpose, unlike root's other identity records: a key a later release added may
    # mark a pause this one can't judge safe to end, so the service stays stopped.
    if (not isinstance(doc, dict) or set(doc) != {"by", "why", "fix", "at", "realm", "store_schema"}
            or doc["by"] not in BY or not all(isinstance(doc[k], str) for k in ("why", "fix", "at"))
            or (doc["by"] == "restore") != (isinstance(doc["realm"], str) and type(doc["store_schema"]) is int)):
        raise StateError(f"{path} is not in the shape this release writes; the identity service stays "
                         f"stopped until it is. Remove it once the service is fine to start.")
    return doc


def clear_left_stopped(paths, by: str) -> None:
    """Remove the marker when `by` wrote it (a restore's is not a switch's to clear)."""
    found = left_stopped(paths)
    if found is not None and found["by"] == by:
        durable_unlink(marker_path(paths))
