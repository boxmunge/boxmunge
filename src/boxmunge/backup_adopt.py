# SPDX-License-Identifier: Apache-2.0
"""Snapshots taken before signing, signed once at the upgrade that brings it.

restore refuses a snapshot with no signature file unless it is given
--allow-unsigned (snapshot_trust). Without adoption, the first rollback
after the upgrade would need that flag for every snapshot already on the
box. So `upgrade --apply`, as root, after the new version is written and
before the timers start, signs each local snapshot that has no signature
file (adopt_at_upgrade), but only when the release it replaces predates
signing (SIGNING_SINCE; a pre-release of it already signs, and a box with
no version file counts as older). That covers the first upgrade and a
re-upgrade after a rollback to such a release; a box that already signs
adopts nothing, and nothing adopts at any other time.

Adoption endorses the bytes in backups/ at the upgrade: a file put there
by hand (or by deploy) before then is adopted like one the box made. Each
snapshot goes through the signer's own checks on the published file
(backup_sign_entry.adopt), in process: adoption has no argv form, so
deploy's sudo rule reaches nothing new. The statement says `adopted`, and
its `created` is the time in the snapshot's name.

Per project, under its lock, through descriptors that follow no link,
newest first (the likeliest restore and rollback targets):
  - a snapshot that already has a signature file is left alone;
  - a `*.tar.gz.age` whose name is not one of the project's snapshots is
    reported and never recorded;
  - every other one is signed, its signature file written beside it as a
    new name (it replaces nothing), the platform owner's, 0600; or it is
    skipped with a warning naming why (a link, another hard link, not the
    platform owner's, over backup_signing.max_size, dated after the
    upgrade, replaced or written to after it was listed). A skipped file
    then needs --allow-unsigned to restore;
  - names dated after the upgrade are left out before the MAX_PER_PROJECT
    cap, so they cannot take the real snapshots' places;
  - a project whose lock is held, whose adoption fails for a reason that is
    not the file's (the key, the config, I/O), or that the apply's time
    budget (APPLY_BUDGET, less SIGN_RESERVE for the last file's ssh-keygen
    runs) did not reach, has its candidates recorded by identity
    (backup_sign_entry.identity: device, inode, size, ctime) in root's
    upgrade-root/adopt-pending.json, at most MAX_PER_PROJECT newest each
    and MAX_PENDING in all. Root's check-all retries exactly those
    (retry_pending, starting files for at most RETRY_BUDGET per run, each
    hash at most RETRY_FILE_EXTRA past it; a file that times out MAX_TRIES
    times is dropped as not adoptable); the signer compares the descriptor
    it hashes with the recorded identity, so a file replaced or rewritten
    since is refused, not adopted.

Nothing here fails the upgrade: each problem is logged, printed, and for a
project's, recorded for the retry.
"""
from __future__ import annotations

import errno
import os
import secrets
import stat
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from boxmunge import backup_sign_entry as signer
from boxmunge import ssh_signing
from boxmunge.backup import (
    AHEAD_SLACK, SIDECAR_SUFFIX, SIG_TEMP_PREFIX, SNAPSHOT_SUFFIX, TEMP_SUFFIX, snapshot_time,
    utc_now,
)
from boxmunge.backup_sign_entry import Identity, identity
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
# Seconds the apply spends adopting before it hands the rest to check-all
# (the timers wait for it), and that one check-all run starts files for.
APPLY_BUDGET = 120
RETRY_BUDGET = 60
# The apply starts a file only with this much of its budget left: the two
# ssh-keygen runs (sign, then verify) and the publish. Its hash stops when
# only their share is left.
SIGN_RESERVE = 2 * ssh_signing.TIMEOUT + 10
# How far past RETRY_BUDGET one file's hash may run in a retry (within its
# own limit), and how many such timeouts make a file not adoptable.
RETRY_FILE_EXTRA = 900
MAX_TRIES = 3
# The newest snapshots per project, and in all, the pending record holds.
MAX_PER_PROJECT = 500
MAX_PENDING = 5000
_WHAT = "the pending backup adoption record"
_BUSY = "busy with another operation"
_OUT_OF_TIME = (f"the upgrade's {APPLY_BUDGET} s for adoption ran out; adoption continues in "
                f"the background (root's check-all)")
_RUN_OUT = "this run's time for adoption ran out"
_UNSIGNED = "it needs --allow-unsigned to restore"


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
    snapshots unsigned. A pre-release of SIGNING_SINCE (0.12.4-rc.1) already
    signs. Raises ReleaseVersionError."""
    semver, _commit = parse_version_string(version)
    semver_precedence(semver)   # the whole of it is semver
    return semver_precedence(semver.partition("-")[0]) < semver_precedence(SIGNING_SINCE)


def adopt_at_upgrade(paths: BoxPaths, replaced: str) -> list[tuple[str, bool]]:
    """Adopt the box's unsigned snapshots if the release `replaced` predates
    signing, for at most APPLY_BUDGET seconds. Returns (text, is_warning)
    lines for the apply's output. Raises only for what no project caused
    (the pending record cannot be written, say); the apply reports that and
    goes on."""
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
    left = _adopt_box(paths, report, None, time.monotonic() + APPLY_BUDGET, clamp=True)
    if left or paths.adopt_pending.exists():
        write_json(paths, paths.adopt_pending, left, _WHAT)
    return report.lines()


def pending(paths: BoxPaths) -> dict[str, int]:
    """{project: snapshots still to adopt} from root's record. Raises
    RecordError, or PermissionError run as deploy."""
    return {p: len(e["files"]) for p, e in sorted(_entries(paths).items())}


def retry_pending(paths: BoxPaths) -> AdoptionReport | None:
    """Root's check-all: adopt the recorded snapshots of projects that were
    busy, failed or out of time at the upgrade, each only while it is the
    file recorded, starting files for at most RETRY_BUDGET seconds (each
    one hashed within its own limit). None when nothing is recorded. A
    project still deferred is logged only when its cause changes."""
    record = _entries(paths)
    if not record:
        return None
    report = AdoptionReport()
    left = _adopt_box(paths, report, record, time.monotonic() + RETRY_BUDGET, clamp=False)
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
            tries = entry.get("tries", {})
            if not (isinstance(files, dict) and isinstance(entry["why"], str) and all(
                    isinstance(v, list) and len(v) == 4 and all(type(i) is int for i in v)
                    for v in files.values()) and isinstance(tries, dict)
                    and all(type(n) is int for n in tries.values())):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise RecordError(f"{paths.adopt_pending}: the entry for {project!r} is not "
                              f"{{why, at (UTC), files: {{name: [dev, ino, size, ctime_ns]}}, "
                              f"tries: {{name: count}}}};"
                              f" repair or remove the file") from None
    return doc


def _upgraded_at(entry: dict[str, Any]) -> datetime:
    """When the upgrade recorded the entry: no name dated later is adopted.
    Raises ValueError or TypeError."""
    return datetime.strptime(entry["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _adopt_box(paths: BoxPaths, report: AdoptionReport,
               record: dict[str, dict[str, Any]] | None, deadline: float,
               clamp: bool) -> dict[str, dict[str, Any]]:
    """Adopt every project's candidates (or, from `record`, the recorded
    ones) until `deadline` (time.monotonic()); with `clamp`, hashing stops
    there too. Returns the new pending record."""
    try:
        projects_fd = open_dir_path(paths.projects)
    except FileNotFoundError:
        return {}
    left: dict[str, dict[str, Any]] = {}
    room = MAX_PENDING
    now = utc_now()
    try:
        st = os.fstat(projects_fd)
        names = sorted(record) if record is not None else _project_names(projects_fd)
        for project in names:
            only = record[project]["files"] if record is not None else None
            at = _upgraded_at(record[project]) if record is not None else now
            tries = dict(record[project].get("tries", {})) if record is not None else {}
            run = _Run(paths, project, st.st_uid, st.st_gid, at, deadline, clamp, report, tries)
            try:
                files = run.adopt(projects_fd, only)
            except Exception as e:  # noqa: BLE001 -- one project's failure never stops the rest
                report.skipped.append((project, "", f"adoption failed "
                                                    f"({type(e).__name__}: {e})"))
                continue
            if files:
                kept = dict(list(files.items())[:room])
                if len(kept) < len(files):
                    report.skipped.append((project, "", f"{len(files) - len(kept)} older "
                                                        f"snapshot(s) are past the {MAX_PENDING} "
                                                        f"the pending record holds"))
                room -= len(kept)
                if kept:
                    left[project] = {"why": report.deferred[project], "at": utc_text(at),
                                     "files": kept}
                    counted = {n: c for n, c in run.tries.items() if n in kept}
                    if counted:
                        left[project]["tries"] = counted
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


@dataclass
class _Run:
    """One project's adoption in one run."""
    paths: BoxPaths
    project: str
    uid: int
    gid: int
    upgraded_at: datetime
    deadline: float
    clamp: bool          # the apply's: hashing stops at the budget too
    report: AdoptionReport
    tries: dict[str, int]   # a file's timeouts so far

    @property
    def start_by(self) -> float:
        """No file is started after this (time.monotonic())."""
        return self.deadline - SIGN_RESERVE if self.clamp else self.deadline

    @property
    def hash_until(self) -> float:
        return (self.deadline - 2 * ssh_signing.TIMEOUT if self.clamp
                else self.deadline + RETRY_FILE_EXTRA)

    @property
    def out_of_time(self) -> str:
        return _OUT_OF_TIME if self.clamp else _RUN_OUT

    def adopt(self, projects_fd: int, only: dict[str, Identity] | None) -> dict[str, Identity]:
        """Returns the candidates left to retry, newest first."""
        try:
            backups_fd = descend(projects_fd, [self.project, "backups"], self.paths.projects)
        except FileNotFoundError:
            return {}
        except OSError as e:
            self.report.skipped.append((
                self.project, "", f"{self.paths.project_backups(self.project)} or a directory "
                                  f"above it is a link or not a directory ({e.strerror}), so "
                                  f"nothing there is adopted"))
            return {}
        try:
            candidates = self._candidates(backups_fd, only)
            with ExitStack() as held:
                why = self._lock(held)
                if why is None:
                    return self._adopt_locked(backups_fd, candidates)
                return self._defer(why, dict(candidates))
        finally:
            os.close(backups_fd)

    def _lock(self, held: ExitStack) -> str | None:
        """Take the project's lock in `held`; or why it was not taken."""
        if time.monotonic() >= self.start_by:
            return self.out_of_time
        try:
            held.enter_context(project_lock(self.project, self.paths))
        except LockError:
            return _BUSY
        except Exception as e:  # noqa: BLE001 -- deferred, never raised
            return f"its lock could not be taken ({type(e).__name__}: {e})"
        return None

    def _candidates(self, backups_fd: int, only: dict[str, Identity] | None,
                    ) -> list[tuple[str, Identity]]:
        """The project's snapshots with no signature file, newest first, at
        most MAX_PER_PROJECT; of `only`, those that are still the file
        recorded (as lstat sees them: the signer checks what it opens).
        Names dated after the upgrade are left out before the cap, or they
        could take every place."""
        found, future = [], []
        for name in os.listdir(backups_fd):
            if not name.endswith(SNAPSHOT_SUFFIX) or (only is not None and name not in only):
                continue
            if lstat_beneath(backups_fd, name + SIDECAR_SUFFIX) is not None:
                self.report.already += 1
                continue
            st = lstat_beneath(backups_fd, name)
            taken = snapshot_time(Path(name), self.project)
            if st is None:
                continue   # removed meanwhile (prune)
            if taken is None:
                self._skip(name, f"it is not named as a snapshot of project {self.project} "
                                 f"taken at a real time")
            elif taken - self.upgraded_at > AHEAD_SLACK:
                future.append(name)
            elif only is not None and identity(st) != only[name]:
                self._skip(name, "it changed after the upgrade recorded it")
            else:
                found.append((taken, name, identity(st)))
        if future:
            self._skip("", f"{len(future)} snapshot name(s) dated after the upgrade (such as "
                           f"{min(future)}) are not adopted: adopted, they would be restore's "
                           f"newest pick until then")
        found.sort(reverse=True)
        if len(found) > MAX_PER_PROJECT:
            self._skip("", f"{len(found) - MAX_PER_PROJECT} older snapshot(s) past the "
                           f"newest {MAX_PER_PROJECT} of the project are not adopted (the "
                           f"newest of them: {found[MAX_PER_PROJECT][1]})")
        return [(name, ident) for _taken, name, ident in found[:MAX_PER_PROJECT]]

    def _adopt_locked(self, backups_fd: int, candidates: list[tuple[str, Identity]],
                      ) -> dict[str, Identity]:
        kept: dict[str, Identity] = {}
        timed_out = ""
        for i, (name, ident) in enumerate(candidates):
            rest = {**kept, **dict(candidates[i:])}
            if time.monotonic() >= self.start_by:
                return self._defer(self.out_of_time, rest)
            try:
                sidecar, stmt = signer.adopt(self.paths, backups_fd, self.project, name,
                                             self.uid, self.upgraded_at, ident,
                                             self.hash_until)
                _publish(backups_fd, name + SIDECAR_SUFFIX, sidecar, self.uid, self.gid)
            except signer.Refused as e:
                if e.code == signer.SignerExit.REFUSED_INPUT:
                    self._skip(name, str(e))
                    continue
                if e.code != signer.SignerExit.TIMEOUT:
                    return self._defer(f"the signer refused ({e.reason}): {e}", rest)
                if self.clamp and time.monotonic() >= self.hash_until:
                    return self._defer(self.out_of_time, rest)
                tries = self.tries.get(name, 0) + 1
                if tries >= MAX_TRIES:
                    self.tries.pop(name, None)
                    self._skip(name, f"not adoptable: hashing it ran past its time limit "
                                     f"{tries} times")
                    continue
                self.tries[name], kept[name] = tries, ident
                timed_out = f"hashing {name} ran past its time limit (try {tries} of {MAX_TRIES})"
                continue
            except FileExistsError:
                self._skip(name, "a signature file appeared beside it meanwhile; it was "
                                 "left alone")
                continue
            except Exception as e:  # noqa: BLE001 -- recorded for the retry, never raised
                return self._defer(f"{type(e).__name__}: {e}", rest)
            log_operation(COMPONENT, f"adopted {name} (sha256 {stmt.sha256[:12]})", self.paths,
                          project=self.project,
                          detail={"sha256": stmt.sha256, "size": stmt.size})
            self.report.adopted.append((self.project, name, stmt.sha256[:12]))
        return self._defer(timed_out, kept)

    def _skip(self, name: str, why: str) -> None:
        self.report.skipped.append((self.project, name, why))

    def _defer(self, why: str, left: dict[str, Identity]) -> dict[str, Identity]:
        if left and why not in (_BUSY, _OUT_OF_TIME, _RUN_OUT):
            log_error(COMPONENT, f"adoption deferred ({len(left)} snapshot(s) recorded for "
                                 f"root's check-all): {why}", self.paths, project=self.project)
        if left:
            self.report.deferred[self.project] = why
        return left


def _publish(backups_fd: int, name: str, data: bytes, uid: int, gid: int) -> None:
    """Write `name` beneath `backups_fd` as a new name, replacing nothing:
    a `.sig-<hex>.tmp` temp made O_EXCL, given to the platform owner on its
    descriptor, synced, then linked to `name` (FileExistsError if taken)."""
    tmp = f"{SIG_TEMP_PREFIX}{secrets.token_hex(6)}{TEMP_SUFFIX}"   # the stale sweep's form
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
