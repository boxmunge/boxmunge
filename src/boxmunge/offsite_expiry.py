# SPDX-License-Identifier: Apache-2.0
"""Off-site expiry: delete remote snapshots older than backup_remote_max_age.

Runs only after the all-projects `rclone copy` succeeded (backup_sync_cmd).
boxmunge computes the exact list; it never runs a blanket
`rclone delete --min-age`, which could remove a signature on its own or a
project's newest snapshot.

- Listing: `rclone lsjson` with the copy's own filters, so nothing else at
  the remote is considered, let alone deleted. A listing that fails, cannot
  be parsed, or lacks a snapshot the box still holds (the copy has just put
  it there) is not trusted: nothing is deleted, and it is reported.
- Names: only `<project>/backups/<snapshot>` and its `.sig`, where the
  project name is valid and the snapshot name parses
  (backup.parse_snapshot), are considered. Anything else is ignored.
- Age comes from the timestamp in the name, never from the remote's
  ModTime (some backends report the upload time).
- A project kept on the box keeps its newest snapshot and its newest signed
  one ("signed": its `.sig` is listed; it is not verified here), and every
  snapshot the box still holds locally (the next copy would only upload it
  again: set backup_max_age to bound both). Its age limit is measured back
  from its newest snapshot when the clock is later than that, so a clock
  jumping ahead never shrinks its history below what max_age spans.
- A project this box recorded deleting (offsite_deleted) and that is not
  on the box expires fully, newest included, by the clock. A project missing
  from the box with no such record is kept as above and warned about: the
  remote path may be shared with another box, or the box rebuilt.
- A project with a snapshot named ahead of the clock (AHEAD_SLACK) is left
  alone and reported, as the local prune does; so is one a preservation
  hold keeps (box-wide or for that project), as root's mirror of the holds
  says (holds.offsite_mirror; a mirror that cannot be trusted stops all
  deletion).
- Deletion runs in two passes: every expired snapshot, then the signatures
  (theirs, and lone ones older than the limit whose snapshot is gone). An
  interruption leaves at worst a lone signature, which a later run removes,
  never a snapshot without its signature.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from boxmunge.backup import (
    AHEAD_SLACK, SIDECAR_SUFFIX, SNAPSHOT_SUFFIX, chown_for_system_container, parse_snapshot,
    snapshot_time,
)
from boxmunge.fs_nofollow import unlink_nofollow
from boxmunge.fs_tree import mkstemp_beneath
from boxmunge.holds.offsite_mirror import OffsiteHolds
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_storage_project_name
from boxmunge.retention_config import parse_age, setting_problems
from boxmunge.system_container import RCLONE_CONFIG, SystemContainerError, SystemTools


def filters(where: str) -> list[str]:
    """rclone's filter flags for what goes off-site under `where`: each
    snapshot and its signature (backup.sidecar_path), nothing else.

    Every rule is a `--filter`, in order, first match wins. Dot-directories
    are excluded first: no project name starts with a dot, and the platform's
    own (paths.PLUGIN_PROJECT_STAGE, root 0711) cannot be listed by the
    system container's remapped root. rclone drops a directory a rule
    excludes from its parent's listing and never opens it; the include
    below alone admits `/<any>/`, dot-directories too, and opening one
    fails the copy. `--include` cannot carry this: rclone adds every
    `--include` before any `--filter`, whatever their order on the line.
    """
    snapshots = [arg for suffix in (SNAPSHOT_SUFFIX, SNAPSHOT_SUFFIX + SIDECAR_SUFFIX)
                 for arg in ("--filter", f"+ {where}*{suffix}")]
    return ["--filter", "- /.*/", *snapshots, "--filter", "- **"]


def remote_join(remote: str, *parts: str) -> str:
    """`remote` with `parts` beneath it: `offsite:` and `offsite:bucket/`
    alike, never a doubled or a leading slash."""
    base = remote if remote.endswith(":") else remote.rstrip("/") + "/"
    return base + "/".join(parts)


ALL_PROJECTS = "/*/backups/"   # the all-projects copy's layout, which expiry lists
LOCK_NAME = ".offsite-expiry.lock"   # in state/backup: one expiry at a time


class ExpiryError(Exception):
    """Expiry did not run, or stopped part-way; the message says why."""


@dataclass(frozen=True)
class RemoteSnapshot:
    project: str
    name: str
    at: datetime
    signed: bool

    @property
    def path(self) -> str:
        return f"{self.project}/backups/{self.name}"


@dataclass
class Listing:
    snapshots: dict[str, list[RemoteSnapshot]] = field(default_factory=dict)
    # A signature whose snapshot is not listed: (project, snapshot name, time)
    lone_sigs: list[RemoteSnapshot] = field(default_factory=list)


@dataclass
class Plan:
    delete: list[RemoteSnapshot] = field(default_factory=list)
    lone_sigs: list[RemoteSnapshot] = field(default_factory=list)
    ahead: list[str] = field(default_factory=list)       # projects left alone
    held: list[str] = field(default_factory=list)
    held_kept: int = 0   # snapshots a hold keeps
    unrecorded: list[str] = field(default_factory=list)  # not on the box, no deletion record
    gone: int = 0   # of `delete`, snapshots of projects this box deleted

    def passes(self) -> tuple[list[str], list[str]]:
        """The remote paths to delete: snapshots first, then signatures."""
        sigs = [s.path + SIDECAR_SUFFIX for s in self.delete if s.signed]
        return ([s.path for s in self.delete],
                sigs + [s.path + SIDECAR_SUFFIX for s in self.lone_sigs])


def remote_max_age(config: dict[str, Any]) -> timedelta | None:
    """backup_remote_max_age, None when unset. Raises ExpiryError when it
    or backup_remote_lifecycle is wrong: never treated as unset."""
    wrong = [f"'{name}' {what}" for name, what in setting_problems(config)
             if name.startswith("backup_remote_")]
    if wrong:
        raise ExpiryError("; ".join(wrong))
    value = config.get("backup_remote_max_age")
    return None if value is None else parse_age(value)


def _snapshot_name(path: str) -> tuple[str, str] | None:
    """(project, file name) of `<project>/backups/<file>`, or None."""
    parts = path.split("/")
    if len(parts) != 3 or parts[1] != "backups":
        return None
    try:
        validate_storage_project_name(parts[0])
    except InvalidProjectName:
        return None
    return parts[0], parts[2]


def parse_listing(stdout: str) -> Listing:
    """The remote's snapshots per project, from `rclone lsjson -R`. Raises
    ExpiryError for output that is not a listing of files."""
    try:
        entries = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise ExpiryError(f"the remote listing is not JSON ({e})") from e
    if not isinstance(entries, list):
        raise ExpiryError("the remote listing is not a list")
    files: set[tuple[str, str]] = set()
    for entry in entries:
        if (not isinstance(entry, dict) or not isinstance(entry.get("Path"), str)
                or entry.get("IsDir") is not False):
            raise ExpiryError(f"the remote listing has an entry that is not a file: "
                              f"{str(entry)[:200]}")
        named = _snapshot_name(entry["Path"])
        if named is not None:
            files.add(named)
    found = Listing()
    for project, name in sorted(files):
        base = name.removesuffix(SIDECAR_SUFFIX)
        at = snapshot_time(Path(base), project)
        if parse_snapshot(Path(base), project) is None or at is None:
            continue
        if base != name:
            if (project, base) not in files:
                found.lone_sigs.append(RemoteSnapshot(project, base, at, True))
            continue
        signed = (project, name + SIDECAR_SUFFIX) in files
        found.snapshots.setdefault(project, []).append(RemoteSnapshot(project, name, at, signed))
    return found


def plan(listing: Listing, max_age: timedelta, now: datetime, on_box: set[tuple[str, str]],
         present: set[str], deleted: set[str], holds: OffsiteHolds) -> Plan:
    """What to delete (see module). `present`: the projects on the box;
    `deleted`: those this box recorded deleting; `holds`: what is held."""
    result = Plan()
    skipped = {s.project for s in listing.lone_sigs if holds.keeps(s.project)}
    for project, snapshots in sorted(listing.snapshots.items()):
        if holds.keeps(project):
            result.held.append(project)
            result.held_kept += len(snapshots)
            skipped.add(project)
            continue
        if any(s.at - now > AHEAD_SLACK for s in snapshots):
            result.ahead.append(project)
            skipped.add(project)
            continue
        ordered = sorted(snapshots, key=lambda s: (s.at, s.name))
        gone = project not in present and project in deleted
        if project not in present and not gone:
            result.unrecorded.append(project)
        if gone:
            keep, since = set(), now
        else:
            signed = [s for s in ordered if s.signed]
            keep = {ordered[-1].name} | ({signed[-1].name} if signed else set())
            since = min(now, ordered[-1].at)
        expired = [s for s in ordered if s.name not in keep
                   and since - s.at > max_age and (project, s.name) not in on_box]
        result.delete += expired
        result.gone += len(expired) if gone else 0
    result.lone_sigs = [s for s in listing.lone_sigs if s.project not in skipped
                        and now - s.at > max_age]
    return result


def present_projects(projects_dir: Path) -> set[str]:
    """The names under projects/. Raises ExpiryError when it cannot be
    listed: a deleted project could not be told from a present one."""
    try:
        return set(os.listdir(projects_dir))
    except OSError as e:
        raise ExpiryError(f"{projects_dir} cannot be listed ({e})") from e


def list_remote(tools: SystemTools, remote: str) -> Listing:
    try:
        listed = tools.run(["rclone", "lsjson", "-R", "--files-only", remote,
                            *filters(ALL_PROJECTS), "--config", RCLONE_CONFIG])
    except SystemContainerError as e:
        raise ExpiryError(f"the remote could not be listed: {e}") from e
    return parse_listing(listed.stdout)


def check_complete(listing: Listing, on_box: set[tuple[str, str]]) -> None:
    """Raise ExpiryError unless every snapshot the box holds is listed: the
    copy has just put each one there, so a listing without one is partial."""
    listed = {(s.project, s.name) for snapshots in listing.snapshots.values()
              for s in snapshots}
    missing = sorted(on_box - listed)
    if missing:
        project, name = missing[0]
        raise ExpiryError(
            f"the remote listing lacks {len(missing)} snapshot(s) the box holds and the "
            f"copy has just made (the first: {project}/backups/{name}), so it is not "
            f"trusted and nothing was deleted")


def delete(tools: SystemTools, paths: BoxPaths, remote: str, todo: Plan) -> None:
    """Delete the plan's snapshots, then its signatures, each pass one
    `rclone delete --files-from-raw`. Raises ExpiryError at a failed pass:
    after the first, signatures are all kept (a later run removes them)."""
    for what, targets in zip(("snapshots", "signatures"), todo.passes()):
        if targets:
            _delete_pass(tools, paths, remote, what, targets)


def _delete_pass(tools: SystemTools, paths: BoxPaths, remote: str, what: str,
                 targets: list[str]) -> None:
    # The list goes where the system container can read it: projects/, under
    # a name the copy's filters never match.
    fd, listed = mkstemp_beneath(paths.projects, prefix=".offsite-expiry-", suffix=".txt")
    try:
        with os.fdopen(fd, "w") as out:
            out.write("\n".join(targets) + "\n")
        chown_for_system_container(listed, paths)
        tools.run(["rclone", "delete", remote, "--files-from-raw", tools.path(listed),
                   "--config", RCLONE_CONFIG])
    except (SystemContainerError, OSError) as e:
        raise ExpiryError(f"deleting {len(targets)} expired {what} failed (some may "
                          f"be gone): {e}") from e
    finally:
        unlink_nofollow(listed, missing_ok=True)
