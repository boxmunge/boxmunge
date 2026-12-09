# SPDX-License-Identifier: Apache-2.0
"""What off-site expiry may know of the preservation holds.

Off-site expiry runs in backup-sync as deploy, and the holds record is
root's alone. So root writes this mirror of it, config/offsite-holds.json:
root's, group deploy, 0640, in config/ (root's, which deploy cannot write),
holding only

    {"version": 1, "box": <a box hold keeps offsite>,
     "projects": [<projects a project hold keeps offsite for>],
     "written_at": <ISO time>}

No reason, id or salt: the audit log already shows deploy which holds exist
and what they keep. Root writes it on every hold change (store.save) and
every retention-apply run (the daily timer), with no holds as well, so a
mirror that is missing, unreadable, not root's, writable by anyone else, or
older than MAX_AGE (the daily job has stopped) is never read as "nothing
held": read_mirror raises MirrorError, and expiry deletes nothing.

A record that cannot be read is mirrored as a box hold (refresh), and a
hold change writes the mirror first for the holds before and after the
change together, so no moment has the mirror holding less than the record.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Iterable

from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_storage_project_name

if TYPE_CHECKING:
    from boxmunge.holds.model import Hold

SOURCE = "offsite"
VERSION = 1
NAME = "offsite-holds.json"
MAX_AGE = timedelta(days=3)
AHEAD = timedelta(minutes=10)
_LIMIT = 64 * 1024
ROOT_UID = 0   # whose the mirror and config/ must be (tests run as another user)


class MirrorError(Exception):
    """The mirror cannot be trusted; the message says why."""


@dataclass(frozen=True)
class OffsiteHolds:
    box: bool
    projects: frozenset[str]

    def keeps(self, project: str) -> bool:
        return self.box or project in self.projects


def mirror_path(paths: BoxPaths) -> Path:
    return paths.config / NAME


def _of(holds: Iterable["Hold"]) -> OffsiteHolds:
    holds = list(holds)
    return OffsiteHolds(
        box=any(h.covers(SOURCE) for h in holds),
        projects=frozenset(h.project for h in holds
                           if h.project is not None and h.covers(SOURCE, h.project)))


def write_mirror(paths: BoxPaths, holds: Iterable["Hold"] = (), *, box: bool = False,
                 now: datetime | None = None) -> None:
    """Root: mirror the open offsite holds among `holds` (`box`: as if a box
    hold kept offsite). Raises OSError."""
    held = _of(holds)
    doc = {"version": VERSION, "box": box or held.box, "projects": sorted(held.projects),
           "written_at": (now or datetime.now(timezone.utc)).isoformat()}
    config_fd = open_dir_path(paths.config)
    try:
        group = os.fstat(config_fd).st_gid   # config/ is root:deploy
    finally:
        os.close(config_fd)
    atomic_write_bytes(mirror_path(paths), (json.dumps(doc) + "\n").encode(), mode=0o640,
                       owner=(os.geteuid(), group))


def refresh(paths: BoxPaths) -> str | None:
    """retention-apply: rewrite the mirror from the record, under the
    record's lock, so a hold change cannot land between the read and the
    write and be overwritten by the older view. A record that cannot be
    read is mirrored as a box hold. When the lock cannot be taken the
    mirror is left as it is (the hold changes keep it). None, or what went
    wrong."""
    from boxmunge.holds.store import HoldStateError, load, locked
    from boxmunge.root_record import RecordError
    try:
        with locked(paths):
            try:
                holds = load(paths)
            except HoldStateError as e:
                holds = None
                problem = f"the holds record cannot be read ({e}): off-site expiry is paused"
            except PermissionError as e:
                return (f"the holds record cannot be read ({e}): refresh must run as root; "
                        f"the off-site holds mirror was not refreshed")
            except OSError as e:
                return (f"the holds record cannot be read ({e}): the off-site holds mirror "
                        f"was not refreshed")
            if holds is not None:
                try:
                    write_mirror(paths, holds)
                except OSError as e:
                    return f"the off-site holds mirror {mirror_path(paths)} cannot be written: {e}"
                return None
            try:
                write_mirror(paths, box=True)
            except OSError as e:
                return f"{problem}, and {mirror_path(paths)} cannot be written: {e}"
            return problem
    except (OSError, RecordError) as e:
        return (f"the holds record's lock cannot be taken ({e}): the off-site holds mirror "
                f"was not refreshed")


def read_mirror(paths: BoxPaths, now: datetime | None = None) -> OffsiteHolds:
    """Deploy (off-site expiry): the offsite holds. Raises MirrorError."""
    path = mirror_path(paths)
    try:
        st_dir = os.lstat(paths.config)
        if (not stat.S_ISDIR(st_dir.st_mode) or st_dir.st_uid != ROOT_UID
                or stat.S_IMODE(st_dir.st_mode) & 0o022):
            raise MirrorError(f"{paths.config} is not root's alone to write")
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except FileNotFoundError:
        raise MirrorError(f"{path} is missing: the daily log-retention job "
                          f"(retention-apply) writes it") from None
    except NotPlainFileError:
        raise MirrorError(f"{path} is a link or not a plain file") from None
    except OSError as e:
        raise MirrorError(f"{path} cannot be read: {e}") from e
    try:
        st = os.fstat(fd)
        if st.st_uid != ROOT_UID or stat.S_IMODE(st.st_mode) & 0o022:
            raise MirrorError(f"{path} is owned by uid {st.st_uid} with mode "
                              f"{stat.S_IMODE(st.st_mode):04o}: it must be root's, 0640")
        data = os.read(fd, _LIMIT + 1)
    except OSError as e:
        raise MirrorError(f"{path} cannot be read: {e}") from e
    finally:
        os.close(fd)
    return _parse(data, path, now or datetime.now(timezone.utc))


def _parse(data: bytes, path: Path, now: datetime) -> OffsiteHolds:
    try:
        doc = json.loads(data) if len(data) <= _LIMIT else None
    except (ValueError, RecursionError):
        doc = None
    if (not isinstance(doc, dict) or set(doc) != {"version", "box", "projects", "written_at"}
            or type(doc["version"]) is not int or doc["version"] != VERSION
            or not isinstance(doc["box"], bool)
            or not isinstance(doc["projects"], list)
            or not isinstance(doc["written_at"], str)):
        raise MirrorError(f"{path} is not a version {VERSION} off-site holds mirror")
    try:
        written = datetime.fromisoformat(doc["written_at"])
        for project in doc["projects"]:
            validate_storage_project_name(project)
    except (ValueError, TypeError, InvalidProjectName) as e:
        raise MirrorError(f"{path} is not a version {VERSION} off-site holds mirror") from e
    if written.tzinfo is None or written - now > AHEAD or now - written > MAX_AGE:
        raise MirrorError(f"{path} was written at {doc['written_at']}, more than "
                          f"{MAX_AGE.days} days ago or ahead of the clock: the daily "
                          f"log-retention job (retention-apply) has not refreshed it")
    return OffsiteHolds(doc["box"], frozenset(doc["projects"]))
