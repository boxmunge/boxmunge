# SPDX-License-Identifier: Apache-2.0
"""The one gate a snapshot passes before anything decrypts it.

restore (the CLI, the API and MCP, rollback's restore through
restore_locked, self-test's) and test-restore reach a snapshot's bytes
only through open_verified, and backup.decrypted_snapshot takes only what
it yields: a descriptor of the file, opened once without following a link,
whose bytes were hashed and matched against the signed statement before
anything else read them. age reads that same descriptor from its start, so
what was verified is what is decrypted.

A snapshot `<name>` is judged by its sidecar `<name>.sig` (backup_signing):

  signed    a trusted key signed it for this project, under this name, with
            this size and sha256 (and, by one of this box's own keys, for
            this box's ID)
  adopted   the same, but signed at the upgrade that introduced signing, not
            when it was taken: its time comes from its name
  unsigned  no sidecar: refused unless this run passes --allow-unsigned

The trusted keys (backup_signing_key.trusted_keys) are this box's key, its
retired keys not distrusted, root's `backup_signing.trusted` in boxmunge.yml
and this run's --trust-key, which nothing writes anywhere. Anything else is
refused with SnapshotRefused, naming the cause and the fix. A sidecar that
is malformed, does not verify or does not match the file has no override.

Without a name, the newest signed `created` among the snapshots whose
signature checks out is used: never the newest mtime, never an unsigned
or untrusted file, so an old genuine snapshot touched to look new is not
picked silently. If that pick's contents then do not match, the run is
refused; it never falls back to another snapshot.

Against the off-site store this is the boundary. Against deploy, which owns
backups/ and may ask root to sign, it is not (docs/on-server/TRUST_MODEL.md).
"""
from __future__ import annotations

import hashlib
import os
import stat
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from boxmunge import backup_signing as bs
from boxmunge.backup import parse_snapshot
from boxmunge.backup_signing_config import KEY_MUST_BE, raw_public_key
from boxmunge.backup_signing_key import (
    ROTATE, PublicRecord, SigningKeyProblem, read_record, trusted_keys,
)
from boxmunge.config import ConfigError
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.fs_tree import lstat_beneath
from boxmunge.fs_walk import open_dir_beneath
from boxmunge.paths import BoxPaths
from boxmunge.safe_text import line
from boxmunge.ssh_signing import SshKeygenError

SIDECAR_SUFFIX = ".sig"
EXIT_REFUSED = 3   # as a hardening rejection: a security refusal, not a failure
_CHUNK = 1 << 20

Status = Literal["signed", "adopted", "unsigned"]
# Listing statuses: Status, plus a sidecar by a key this box does not trust,
# and one that is broken or does not match its file.
ListStatus = Literal["signed", "adopted", "unsigned", "untrusted", "invalid"]

# Causes that are the box's, not one snapshot's: never passed over.
_BOX_WIDE = frozenset({"no-record", "signing-record", "config", "ssh-keygen"})


class SnapshotRefused(Exception):
    """A snapshot that may not be used. `reason` is a short code, `cause`
    says what is wrong, `fix` what to do; `exit_code` is EXIT_REFUSED, or
    1 when there is simply nothing to restore."""

    def __init__(self, reason: str, cause: str, fix: str, *,
                 exit_code: int = EXIT_REFUSED) -> None:
        super().__init__(f"{cause}. {fix}")
        self.reason, self.cause, self.fix, self.exit_code = reason, cause, fix, exit_code


@dataclass(frozen=True)
class TrustOptions:
    """One run's overrides, from its flags. Never written anywhere."""

    allow_unsigned: bool = False
    trust_key: str | None = None

    def __post_init__(self) -> None:
        if self.trust_key is not None:
            try:
                raw_public_key(self.trust_key)
            except ValueError:
                raise ValueError(f"--trust-key must be {KEY_MUST_BE}") from None


@dataclass(frozen=True)
class Claim:
    """What a snapshot's sidecar says, once it checks out."""

    name: str
    status: Status
    statement: bs.Statement | None   # None when unsigned
    signer: str | None               # whose key, and its fingerprint

    def describe(self, now: datetime | None = None) -> list[str]:
        """Lines for the operator: who signed it, and when it was taken."""
        stmt = self.statement
        if stmt is None:
            return ["UNSIGNED: used on your word (--allow-unsigned); nothing shows "
                    "where it came from."]
        lines = [f"Signed by {self.signer}, box {stmt.box}.",
                 f"Taken {stmt.created} ({_age(stmt.created, now)})."]
        if stmt.adopted:
            lines.append(f"Adopted at the upgrade on {stmt.signed_at}: signed then, not "
                         f"when it was taken.")
        return lines


@dataclass(frozen=True)
class Verified(Claim):
    """A Claim whose bytes were hashed through `fd`, at offset 0 now."""

    fd: int


def sidecar_name(snapshot: str) -> str:
    return snapshot + SIDECAR_SUFFIX


def _age(created: str, now: datetime | None) -> str:
    then = datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    hours = int(((now or datetime.now(timezone.utc)) - then).total_seconds() // 3600)
    if hours < 0:
        return "in the future by this box's clock"
    return f"{hours} hours ago" if hours < 48 else f"{hours // 24} days ago"


def _no_override(project: str) -> str:
    return (f"No flag overrides this. Use another snapshot (restore {project} lists them), "
            f"or fetch an intact copy of both the snapshot and its .sig file")


class _Trust:
    """The trusted keys, loaded once per run, and only when a sidecar needs them."""

    def __init__(self, paths: BoxPaths, options: TrustOptions) -> None:
        self.paths, self.options = paths, options
        self._loaded: tuple[dict[str, bs.PublicKey], PublicRecord] | None = None

    def load(self) -> tuple[dict[str, bs.PublicKey], PublicRecord]:
        if self._loaded is None:
            extra = [self.options.trust_key] if self.options.trust_key else []
            record_path = self.paths.backup_signing_record
            try:
                self._loaded = trusted_keys(self.paths, extra), read_record(self.paths)
            except FileNotFoundError:
                raise SnapshotRefused(
                    "no-record", f"this box has no backup signing record ({record_path}), "
                                 f"so no signature can be checked",
                    f"restore it from your recovery notes, or start a new key: {ROTATE}"
                ) from None
            except SigningKeyProblem as e:
                raise SnapshotRefused("signing-record", e.cause, e.fix) from None
            except (ConfigError, ValueError) as e:   # neither message holds a value
                raise SnapshotRefused(
                    "config", f"the trusted keys cannot be read from boxmunge.yml: {e}",
                    "fix backup_signing in boxmunge.yml (as root), then run again") from None
        return self._loaded

    def origin(self, key: bs.PublicKey) -> str:
        record = self.load()[1]
        if key.text == record.public_key:
            who = "this box's key"
        elif key.text in {r.key for r in record.retired}:
            who = "a retired key of this box"
        elif key.text == self.options.trust_key:
            who = "the key given with --trust-key"
        else:
            who = "a key trusted in boxmunge.yml (backup_signing.trusted)"
        return f"{who} {key.fingerprint}"


def _untrusted(project: str, name: str, key: bs.PublicKey, options: TrustOptions,
               verb: str) -> SnapshotRefused:
    given = ""
    if options.trust_key:
        given = (f"; the key given with --trust-key "
                 f"({bs.parse_key_text(options.trust_key).fingerprint}) is not that key")
    return SnapshotRefused(
        "unknown-key", f"{name} is signed by a key this box does not trust "
                       f"({key.fingerprint}){given}",
        f"If it was made on another box of yours, compare that fingerprint with "
        f"'backup-key show' there, then trust its key for this run only: {verb} {project} "
        f"{name} --trust-key <that key>. To trust it for good, root adds it to "
        f"backup_signing.trusted in boxmunge.yml. A key retired with "
        f"'{ROTATE} --distrust-old' is not trusted either")


def _read_sidecar(backups_fd: int, name: str, project: str) -> bytes | None:
    try:
        fd = open_regular_nofollow(Path(sidecar_name(name)), os.O_RDONLY, dir_fd=backups_fd)
    except FileNotFoundError:
        return None
    except NotPlainFileError:
        raise SnapshotRefused("sidecar-not-plain",
                              f"the signature file {sidecar_name(name)} is a link or not a "
                              f"plain file with one link", _no_override(project)) from None
    with os.fdopen(fd, "rb") as f:
        return f.read(bs.MAX_SIDECAR + 1)


def _match(stmt: bs.Statement, project: str, name: str, size: int, key: bs.PublicKey,
           record: PublicRecord) -> None:
    """The signed statement is about this file, here."""
    fix = _no_override(project)
    if stmt.scope != bs.project_scope(project):
        raise SnapshotRefused("wrong-scope", f"{name} is signed as a backup of "
                                             f"{line(stmt.scope)}, not of project {project}: "
                                             f"another backup put in its place", fix)
    if stmt.name != name:
        raise SnapshotRefused("renamed", f"{name} was signed under the name "
                                         f"{line(stmt.name)}: it was renamed since", fix)
    own = {record.public_key} | {r.key for r in record.retired}
    if key.text in own and stmt.box != record.box:
        raise SnapshotRefused("wrong-box", f"{name} is signed by this box's key for box "
                                           f"{line(stmt.box)}, not this box ({record.box})",
                              fix)
    if stmt.size != size:
        raise SnapshotRefused("size-mismatch", f"{name} is {size} bytes, but {stmt.size} "
                                               f"bytes were signed: truncated or altered", fix)


def _judge(trust: _Trust, project: str, backups_fd: int, name: str, size: int,
           verb: str) -> Claim:
    raw = _read_sidecar(backups_fd, name, project)
    if raw is None:
        if trust.options.allow_unsigned:
            return Claim(name, "unsigned", None, None)
        raise SnapshotRefused(
            "unsigned", f"{name} has no signature file ({sidecar_name(name)}): this box did "
                        f"not sign it, so nothing shows where it came from (a copy fetched "
                        f"back from off-site, or a backup from another box)",
            f"If you know where it came from, run it again with --allow-unsigned: "
            f"{verb} {project} {name} --allow-unsigned")
    try:
        sidecar = bs.parse_sidecar(raw)
    except bs.SignatureRefused as e:
        raise SnapshotRefused(e.reason, f"the signature file {sidecar_name(name)} cannot be "
                                        f"used: {e}", _no_override(project)) from None
    keys, record = trust.load()
    try:
        stmt = bs.verify(sidecar, keys)
    except bs.SignatureRefused as e:
        if e.reason == "unknown-key":
            raise _untrusted(project, name, sidecar.key, trust.options, verb) from None
        raise SnapshotRefused(e.reason, f"{name}: {e}", _no_override(project)) from None
    except SshKeygenError as e:
        raise SnapshotRefused("ssh-keygen", f"the signature on {name} could not be checked: "
                                            f"{line(str(e))}",
                              "install openssh-client (ssh-keygen), then run again") from None
    _match(stmt, project, name, size, sidecar.key, record)
    return Claim(name, "adopted" if stmt.adopted else "signed", stmt,
                 trust.origin(sidecar.key))


def _check_digest(fd: int, stmt: bs.Statement, project: str) -> None:
    """Hash the descriptor's bytes against the statement; leave it at 0."""
    digest, total = hashlib.sha256(), 0
    os.lseek(fd, 0, os.SEEK_SET)
    while chunk := os.read(fd, _CHUNK):
        total += len(chunk)
        if total > stmt.size:
            break
        digest.update(chunk)
    if total != stmt.size:
        raise SnapshotRefused("size-mismatch", f"{stmt.name} changed size while it was "
                                               f"checked", _no_override(project))
    if digest.hexdigest() != stmt.sha256:
        raise SnapshotRefused("digest-mismatch", f"{stmt.name}'s contents are not what was "
                                                 f"signed (sha256 differs): altered",
                              _no_override(project))
    os.lseek(fd, 0, os.SEEK_SET)


def _backups_dir(paths: BoxPaths, project: str) -> int:
    where = paths.project_backups(project)
    try:
        return open_dir_beneath(paths.projects, [project, "backups"])
    except FileNotFoundError:
        raise SnapshotRefused("no-snapshots", f"no backup snapshots found for {project}",
                              f"there is no {where}", exit_code=1) from None
    except OSError as e:
        raise SnapshotRefused("backups-dir", f"{where} or a directory above it is a link or "
                                             f"not a directory ({e.strerror})",
                              "it must be the project's own directory; fix it, then run "
                              "again") from None


def _check_name(project: str, name: str) -> None:
    if "/" in name or parse_snapshot(Path(name), project) is None:
        raise SnapshotRefused(
            "bad-name", f"{line(name)!r} is not a snapshot name of project {project}",
            f"name one of the files 'restore {project}' lists "
            f"({project}-<time>[-<unique>]-<kind>.tar.gz.age)")


def _pick(trust: _Trust, project: str, backups_fd: int, verb: str) -> str:
    """The newest signed snapshot whose signature checks out; each one
    passed over is named, with why."""
    ranked: list[tuple[str, str]] = []
    passed: list[str] = []
    for entry in sorted(os.listdir(backups_fd)):
        if parse_snapshot(Path(entry), project) is None:
            continue
        st = lstat_beneath(backups_fd, entry)
        if st is None:
            continue   # removed meanwhile (prune)
        if not stat.S_ISREG(st.st_mode):
            passed.append(f"{entry}: a link or not a plain file")
            continue
        try:
            claim = _judge(trust, project, backups_fd, entry, st.st_size, verb)
        except SnapshotRefused as e:
            if e.reason in _BOX_WIDE:
                raise
            passed.append(f"{entry}: {e.cause}")
            continue
        if claim.statement is None:
            passed.append(f"{entry}: unsigned (an unsigned snapshot is used only by name)")
            continue
        ranked.append((claim.statement.created, entry))
    for why in passed:
        print(f"  Passed over {why}", file=sys.stderr)
    if ranked:
        return max(ranked)[1]
    if not passed:
        raise SnapshotRefused("no-snapshots", f"no backup snapshots found for {project}",
                              f"take one first: backup {project}", exit_code=1)
    raise SnapshotRefused(
        "none-trusted", f"no snapshot of {project} has a signature this box trusts",
        f"name the one to use, as the reasons above say: {verb} {project} <snapshot> "
        f"(with --allow-unsigned or --trust-key <key> where that is the reason)")


def _resolve(paths: BoxPaths, project: str, name: str | None, options: TrustOptions,
             verb: str) -> tuple[Claim, int]:
    """The core preview and open_verified share: the snapshot chosen and
    judged by its sidecar, and a descriptor of it (the caller closes it)."""
    trust = _Trust(paths, options)
    backups_fd = _backups_dir(paths, project)
    try:
        if name is None:
            name = _pick(trust, project, backups_fd, verb)
        _check_name(project, name)
        try:
            fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=backups_fd)
        except FileNotFoundError:
            raise SnapshotRefused("not-found", f"snapshot not found: {name}",
                                  f"'restore {project}' lists the snapshots there",
                                  exit_code=1) from None
        except NotPlainFileError:
            raise SnapshotRefused("not-plain-file", f"{name} is a link or not a plain file "
                                                    f"with one link", _no_override(project)
                                  ) from None
        try:
            return _judge(trust, project, backups_fd, name, os.fstat(fd).st_size, verb), fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(backups_fd)


def preview(paths: BoxPaths, project: str, name: str | None, options: TrustOptions,
            verb: str = "restore") -> Claim:
    """Which snapshot a run would use and what its signature says, checked
    as open_verified checks it except for the contents (hashed there). For
    the confirmation prompt, before the project lock. Raises SnapshotRefused."""
    claim, fd = _resolve(paths, project, name, options, verb)
    os.close(fd)
    return claim


@contextmanager
def open_verified(paths: BoxPaths, project: str, name: str | None, options: TrustOptions,
                  verb: str = "restore") -> Iterator[Verified]:
    """The snapshot, checked in full: its signature, statement, size and
    sha256, the bytes hashed through the descriptor yielded (at offset 0),
    closed on exit. The only way to a snapshot's bytes. Raises
    SnapshotRefused before anything reads it otherwise."""
    claim, fd = _resolve(paths, project, name, options, verb)
    try:
        if claim.statement is not None:
            _check_digest(fd, claim.statement, project)
        yield Verified(claim.name, claim.status, claim.statement, claim.signer, fd=fd)
    finally:
        os.close(fd)


def list_statuses(paths: BoxPaths, project: str, names: list[str]) -> dict[str, ListStatus]:
    """Each snapshot's signature status for a listing: its signature and
    statement, not its contents (a restore hashes those). Raises
    SnapshotRefused for a box-wide problem (no record, broken config).
    "invalid" is what restore refuses whatever its flags."""
    if not names:
        return {}
    trust = _Trust(paths, TrustOptions(allow_unsigned=True))
    backups_fd = _backups_dir(paths, project)
    statuses: dict[str, ListStatus] = {}
    try:
        for name in names:
            st = lstat_beneath(backups_fd, name)
            if (st is None or not stat.S_ISREG(st.st_mode)
                    or parse_snapshot(Path(name), project) is None):
                statuses[name] = "invalid"
                continue
            try:
                statuses[name] = _judge(trust, project, backups_fd, name, st.st_size,
                                        "restore").status
            except SnapshotRefused as e:
                if e.reason in _BOX_WIDE:
                    raise
                statuses[name] = "untrusted" if e.reason == "unknown-key" else "invalid"
    finally:
        os.close(backups_fd)
    return statuses
