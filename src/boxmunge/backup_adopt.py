# SPDX-License-Identifier: Apache-2.0
"""Snapshots taken before signing, signed once at the upgrade that brings it.

restore refuses a snapshot with no signature file unless it is given
--allow-unsigned (snapshot_trust). Without adoption, the first rollback
after the upgrade would need that flag for every snapshot already on the
box. So `upgrade --apply`, as root, after the new version is written and
before the timers start, signs each local snapshot that has no signature
file (adopt_at_upgrade), but only when the release it replaces predates
signing (SIGNING_SINCE). That covers the first upgrade and a re-upgrade
after a rollback to such a release; a box that already signs adopts
nothing, and nothing adopts at any other time.

Adoption endorses the bytes in backups/ at the upgrade: a file put there
by hand (or by deploy) before then is adopted like one the box made. Each
snapshot goes through the signer's own checks on the published file
(backup_sign_entry.adopt), in process: adoption has no argv form, so
deploy's sudo rule reaches nothing new. The statement says `adopted`, and
its `created` is the time in the snapshot's name.

Per project, under its lock, through descriptors that follow no link:
  - a snapshot that already has a signature file is left alone;
  - every other `*.tar.gz.age` is signed, its signature file written beside
    it as a new name (it replaces nothing), the platform owner's, 0600; or
    it is skipped with a warning naming why (a link, another hard link, not
    the platform owner's, over backup_signing.max_size, a name that is not
    this project's snapshot or names no real time). A skipped file then
    needs --allow-unsigned to restore;
  - a project whose lock is held, or whose adoption fails for a reason that
    is not the file's (the key, the config, I/O), has its candidates
    recorded by identity (inode, size, ctime) in root's
    upgrade-root/adopt-pending.json. Root's check-all retries exactly those
    (retry_pending) and drops a file whose identity changed.

Nothing here fails the upgrade: each problem is logged, printed, and for a
project's, recorded for the retry.
"""
from __future__ import annotations

import errno
import os
import secrets
import stat
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from boxmunge import backup_sign_entry as signer
from boxmunge.backup import utc_now
from boxmunge.backup_signing_key import utc_text
from boxmunge.fileutil import LockError, project_lock
from boxmunge.fs_tree import lstat_beneath
from boxmunge.fs_walk import descend, open_dir_path, running_as_root
from boxmunge.log import log_error, log_operation, log_warning
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name
from boxmunge.release_version import ReleaseVersionError, semver_precedence
from boxmunge.root_record import RecordError, read_json, write_json
from boxmunge.version import parse_version_string

__all__ = ["SIGNING_SINCE", "AdoptionReport", "RecordError", "adopt_at_upgrade", "pending",
           "retry_pending"]

# The first release that signs its snapshots when it takes them.
SIGNING_SINCE = "0.12.4"
COMPONENT = "backup-adopt"
SNAPSHOT_SUFFIX = ".tar.gz.age"
SIDECAR_SUFFIX = ".sig"       # backup.sidecar_path's form: <snapshot>.sig
SIG_TEMP_PREFIX = ".sig-"     # swept by backup's stale sweep when left behind
_WHAT = "the pending backup adoption record"
_BUSY = "busy with another operation"
_UNSIGNED = "it needs --allow-unsigned to restore"

Identity = list[int]


@dataclass
class AdoptionReport:
    adopted: list[tuple[str, str, str]] = field(default_factory=list)  # project, name, sha256[:12]
    skipped: list[tuple[str, str, str]] = field(default_factory=list)  # project, name, why
    deferred: dict[str, str] = field(default_factory=dict)             # project -> why
    already: int = 0   # snapshots that had a signature file

    def lines(self) -> list[tuple[str, bool]]:
        """(text, is_warning) for the apply's output."""
        out: list[tuple[str, bool]] = []
        per: dict[str, int] = {}
        for project, _name, _digest in self.adopted:
            per[project] = per.get(project, 0) + 1
        out.append((f"Adopted {len(self.adopted)} snapshot(s)"
                    + (f": {', '.join(f'{p} {n}' for p, n in sorted(per.items()))}" if per else "")
                    + f"; {self.already} already had a signature file.", False))
        for project, name, why in self.skipped:
            what = f"{project}/{name}" if name else project
            out.append((f"Not adopted: {what}: {why}; {_UNSIGNED}.", True))
        for project, why in sorted(self.deferred.items()):
            out.append((f"Deferred: {project}: {why}. Its snapshots are recorded; root's "
                        f"check-all signs them once it can.", True))
        return out


def predates_signing(version: str) -> bool:
    """Whether the release `version` (config/version's form) took its
    snapshots unsigned. Raises ReleaseVersionError."""
    semver, _commit = parse_version_string(version)
    return semver_precedence(semver) < semver_precedence(SIGNING_SINCE)


def adopt_at_upgrade(paths: BoxPaths, replaced: str) -> list[tuple[str, bool]]:
    """Adopt the box's unsigned snapshots if the release `replaced` predates
    signing. Returns (text, is_warning) lines for the apply's output. Raises
    only for what no project caused (the pending record cannot be written,
    say); the apply reports that and goes on."""
    try:
        due = predates_signing(replaced)
    except ReleaseVersionError as e:
        log_error(COMPONENT, f"cannot tell whether {replaced!r} predates signing: {e}", paths)
        return [(f"Not adopted: the replaced release's version {replaced!r} cannot be "
                 f"compared ({e}); snapshots without a signature file need "
                 f"--allow-unsigned to restore.", True)]
    if not due:
        return [(f"Not needed: {replaced} already signs its snapshots.", False)]
    if not running_as_root():
        return [("Skipped: only root can sign them (the upgrade shim runs this as root); "
                 "snapshots without a signature file need --allow-unsigned to restore.", True)]
    report = AdoptionReport()
    left = _adopt_box(paths, report, None)
    if left or paths.adopt_pending.exists():
        write_json(paths, paths.adopt_pending, left, _WHAT)
    return report.lines()


def pending(paths: BoxPaths) -> dict[str, int]:
    """{project: snapshots still to adopt} from root's record. Raises
    RecordError, or PermissionError run as deploy."""
    return {p: len(e["files"]) for p, e in sorted(_entries(paths).items())}


def retry_pending(paths: BoxPaths) -> AdoptionReport | None:
    """Root's check-all: adopt the recorded snapshots of projects that were
    busy or failed at the upgrade, each only while its identity is the one
    recorded. None when nothing is recorded. A project still deferred is
    logged only when its cause changes."""
    record = _entries(paths)
    if not record:
        return None
    report = AdoptionReport()
    left = _adopt_box(paths, report, record)
    for project, entry in left.items():
        before = record.get(project, {}).get("why")
        if before is not None and before != entry["why"]:
            log_warning(COMPONENT, f"adoption still deferred: {entry['why']}", paths,
                        project=project)
    if left != record:
        write_json(paths, paths.adopt_pending, left, _WHAT)
    return report


def _entries(paths: BoxPaths) -> dict[str, dict[str, Any]]:
    doc = read_json(paths, paths.adopt_pending, _WHAT)
    for project, entry in doc.items():
        try:
            files = entry["files"]
            _upgraded_at(entry)
            if not (isinstance(files, dict) and isinstance(entry["why"], str) and all(
                    isinstance(v, list) and len(v) == 4 and all(type(i) is int for i in v)
                    for v in files.values())):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise RecordError(f"{paths.adopt_pending}: the entry for {project!r} is not "
                              f"{{why, at (UTC), files: {{name: [dev, ino, size, ctime_ns]}}}};"
                              f" repair or remove the file") from None
    return doc


def _upgraded_at(entry: dict[str, Any]) -> datetime:
    """When the upgrade recorded the entry: no name dated later is adopted.
    Raises ValueError or TypeError."""
    return datetime.strptime(entry["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _identity(st: os.stat_result) -> Identity:
    return [st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns]


def _adopt_box(paths: BoxPaths, report: AdoptionReport,
               record: dict[str, dict[str, Any]] | None) -> dict[str, dict[str, Any]]:
    """Adopt every project's candidates (or, from `record`, the recorded
    ones). Returns the new pending record."""
    try:
        projects_fd = open_dir_path(paths.projects)
    except FileNotFoundError:
        return {}
    left: dict[str, dict[str, Any]] = {}
    now = utc_now()
    try:
        st = os.fstat(projects_fd)
        names = sorted(record) if record is not None else _project_names(projects_fd)
        for project in names:
            only = record[project]["files"] if record is not None else None
            at = _upgraded_at(record[project]) if record is not None else now
            try:
                files = _adopt_project(paths, projects_fd, st.st_uid, st.st_gid, project,
                                       only, at, report)
            except Exception as e:  # noqa: BLE001 -- one project's failure never stops the rest
                report.skipped.append((project, "", f"adoption failed "
                                                    f"({type(e).__name__}: {e})"))
                continue
            if files:
                left[project] = {"why": report.deferred[project], "at": utc_text(at),
                                 "files": files}
    finally:
        os.close(projects_fd)
    for project, name, why in report.skipped:
        log_warning(COMPONENT, f"not adopted: {name or 'the project'}: {why}", paths,
                    project=project)
    return left


def _project_names(projects_fd: int) -> list[str]:
    names = []
    for name in sorted(os.listdir(projects_fd)):
        try:
            validate_project_name(name)
        except InvalidProjectName:
            continue
        st = lstat_beneath(projects_fd, name)
        if st is not None and stat.S_ISDIR(st.st_mode):
            names.append(name)
    return names


def _adopt_project(paths: BoxPaths, projects_fd: int, uid: int, gid: int, project: str,
                   only: dict[str, Identity] | None, upgraded_at: datetime,
                   report: AdoptionReport) -> dict[str, Identity]:
    """One project's adoption. Returns its candidates left to retry."""
    try:
        backups_fd = descend(projects_fd, [project, "backups"], paths.projects)
    except FileNotFoundError:
        return {}
    except OSError as e:
        report.skipped.append((project, "", f"{paths.project_backups(project)} or a directory "
                                            f"above it is a link or not a directory "
                                            f"({e.strerror}), so nothing there is adopted"))
        return {}
    try:
        try:
            with project_lock(project, paths):
                return _adopt_locked(paths, backups_fd, uid, gid, project, only,
                                     upgraded_at, report)
        except LockError:
            report.deferred[project] = _BUSY
            return {name: _identity(st) for name, st in
                    _candidates(backups_fd, project, only, AdoptionReport()).items()}
    finally:
        os.close(backups_fd)


def _candidates(backups_fd: int, project: str, only: dict[str, Identity] | None,
                report: AdoptionReport) -> dict[str, os.stat_result]:
    """The snapshots with no signature file ({name: lstat}), or of `only`
    those whose identity is still the one recorded."""
    found = {}
    for name in sorted(os.listdir(backups_fd)):
        if not name.endswith(SNAPSHOT_SUFFIX) or (only is not None and name not in only):
            continue
        if lstat_beneath(backups_fd, name + SIDECAR_SUFFIX) is not None:
            report.already += 1
            continue
        st = lstat_beneath(backups_fd, name)
        if st is None:
            continue   # removed meanwhile (prune)
        if only is not None and _identity(st) != only[name]:
            report.skipped.append((project, name, "it changed after the upgrade recorded it, "
                                                  "so it is not adopted"))
            continue
        found[name] = st
    return found


def _adopt_locked(paths: BoxPaths, backups_fd: int, uid: int, gid: int, project: str,
                  only: dict[str, Identity] | None, upgraded_at: datetime,
                  report: AdoptionReport) -> dict[str, Identity]:
    candidates = list(_candidates(backups_fd, project, only, report).items())
    for i, (name, st) in enumerate(candidates):
        try:
            sidecar, stmt = signer.adopt(paths, backups_fd, project, name, uid, upgraded_at)
            _publish(backups_fd, name + SIDECAR_SUFFIX, sidecar, uid, gid)
        except signer.Refused as e:
            if e.code != signer.SignerExit.REFUSED_INPUT:
                return _defer(paths, project, f"the signer refused ({e.reason}): {e}",
                              candidates[i:], report)
            report.skipped.append((project, name, str(e)))
            continue
        except FileExistsError:
            report.skipped.append((project, name, "a signature file appeared beside it "
                                                  "meanwhile; it was left alone"))
            continue
        except Exception as e:  # noqa: BLE001 -- recorded for the retry, never raised
            return _defer(paths, project, f"{type(e).__name__}: {e}", candidates[i:], report)
        log_operation(COMPONENT, f"adopted {name} (sha256 {stmt.sha256[:12]})", paths,
                      project=project, detail={"sha256": stmt.sha256, "size": stmt.size})
        report.adopted.append((project, name, stmt.sha256[:12]))
    return {}


def _defer(paths: BoxPaths, project: str, why: str,
           left: list[tuple[str, os.stat_result]],
           report: AdoptionReport) -> dict[str, Identity]:
    log_error(COMPONENT, f"adoption deferred ({len(left)} snapshot(s) recorded for root's "
                         f"check-all): {why}", paths, project=project)
    report.deferred[project] = why
    return {name: _identity(st) for name, st in left}


def _publish(backups_fd: int, name: str, data: bytes, uid: int, gid: int) -> None:
    """Write `name` beneath `backups_fd` as a new name, replacing nothing:
    a `.sig-<hex>.tmp` temp made O_EXCL, given to the platform owner on its
    descriptor, synced, then linked to `name` (FileExistsError if taken)."""
    tmp = f"{SIG_TEMP_PREFIX}{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=backups_fd)
    try:
        try:
            st = os.fstat(fd)
            if (st.st_uid, st.st_gid) != (uid, gid):
                os.fchown(fd, uid, gid)
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError(errno.EIO, f"writing {name} wrote nothing")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(tmp, name, src_dir_fd=backups_fd, dst_dir_fd=backups_fd,
                follow_symlinks=False)
    finally:
        try:
            os.unlink(tmp, dir_fd=backups_fd)
        except FileNotFoundError:
            pass
    os.fsync(backups_fd)
