# SPDX-License-Identifier: Apache-2.0
"""The box's backup signing key and its public record.

    config/signing/                     root:root 0700, never in a container
    config/signing/backup-signing.key   root:root 0600, Ed25519, OpenSSH format
    config/backup-signing.pub           root:deploy 0640, the public record:
        {"v": 1, "box": <box ID>, "public_key": <key text>, "created": <UTC>,
         "retired": [{"key", "retired_at", "distrusted"}, ...]}

Only root writes either, and only from the private key (ensure, rotate);
nothing here takes a key, a box ID or a label from input. The box ID is a
random ID (no time in it), kept across rotations; nothing else identifies the box. Keys
are made by ssh-keygen (ssh_signing), under a temporary name in the 0700
directory, then renamed into place.

The key is read through descriptors only: the directory reached by
fs_walk.open_dir_path and checked by fstat (owned by the reader, mode 0700),
then the key opened beneath it without following a link and checked the
same way (owned by the reader, no group or other bits). The signer is root,
so on a box "owned by the reader" means root's. Every refusal names the file
and the fix; there is no fallback key and no key made on the fly.
"""
from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from boxmunge import ssh_signing
from boxmunge.backup_signing import (
    BOX_ID, FORMAT_VERSION, NEWER_RELEASE, UTC_TIME, PublicKey, SignatureRefused, new_box_id,
    parse_key_text, public_from_ssh_blob,
)
from boxmunge.backup_signing_config import BLOCK, signing_settings
from boxmunge.config import load_config
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.fs_tree import lstat_beneath, mkdir_nofollow
from boxmunge.fs_walk import open_dir_beneath, open_dir_path
from boxmunge.paths import BoxPaths

KEY_LIMIT = 4096
RECORD_LIMIT = 64 * 1024
ROTATE = "sudo boxmunge-server backup-key rotate"
LOCK_NAME = ".key.lock"


class SigningKeyProblem(Exception):
    """The key or the record cannot be used: `cause` says what, `fix` what to do."""

    def __init__(self, cause: str, fix: str) -> None:
        super().__init__(f"{cause}. {fix}")
        self.cause = cause
        self.fix = fix


@dataclass(frozen=True)
class RetiredKey:
    key: str
    retired_at: str
    distrusted: bool


@dataclass(frozen=True)
class PublicRecord:
    box: str
    public_key: str
    created: str
    retired: tuple[RetiredKey, ...]

    def to_json(self) -> bytes:
        doc = {"v": FORMAT_VERSION, "box": self.box, "public_key": self.public_key,
               "created": self.created,
               "retired": [{"key": r.key, "retired_at": r.retired_at, "distrusted": r.distrusted}
                           for r in self.retired]}
        return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("ascii")


@dataclass(frozen=True)
class EnsureResult:
    created: bool
    record: PublicRecord


def utc_text(when: datetime | None = None) -> str:
    """A UTC time as the statement and record carry it (to the second)."""
    return (when or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def _read_limited(fd: int, limit: int, path: Path) -> bytes:
    with os.fdopen(fd, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise SigningKeyProblem(f"{path} is over {limit} bytes, so it is not what boxmunge wrote",
                                f"remove it, then: {ROTATE}")
    return data


def _busy(path: Path, e: OSError) -> Exception:
    """EAGAIN is the name being replaced as it was opened: say so, ask for a retry. Any other error stands."""
    if e.errno != errno.EAGAIN:
        return e
    return SigningKeyProblem(f"{path} was being replaced as it was opened", "try again")


def _open_signing_dir(paths: BoxPaths) -> int:
    d = paths.signing_dir
    try:
        fd = open_dir_beneath(paths.config, [d.name])   # a link there is refused
    except FileNotFoundError:
        raise SigningKeyProblem(f"{d} is missing", f"recreate the key: {ROTATE}") from None
    except OSError as e:
        raise SigningKeyProblem(f"{d} cannot be opened as a directory ({e.strerror})",
                                f"it must be a plain directory, root:root 0700") from None
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise SigningKeyProblem(
            f"{d} is owned by uid {st.st_uid} with mode {stat.S_IMODE(st.st_mode):04o}; it must "
            f"be root's, mode 0700", f"fix it: sudo chown root:root {d} && sudo chmod 0700 {d}")
    return fd


def load_private_key(paths: BoxPaths) -> PublicKey:
    """The public half of the private key, once the key file is checked:
    root's, mode 0600, a plain file with one link beneath the checked
    directory, an unencrypted OpenSSH Ed25519 key whose private part holds
    the key its header names. The signer then signs with that path, which
    only root can change. Raises SigningKeyProblem."""
    path = paths.backup_signing_key
    dir_fd = _open_signing_dir(paths)
    try:
        fd = open_regular_nofollow(Path(path.name), os.O_RDONLY, dir_fd=dir_fd)
    except FileNotFoundError:
        raise SigningKeyProblem(f"the signing key {path} is missing (lost)",
                                f"start a new key: {ROTATE}") from None
    except NotPlainFileError:
        raise SigningKeyProblem(f"the signing key {path} is a link, or not a plain file with "
                                f"one link", f"remove it, then: {ROTATE}") from None
    except OSError as e:
        raise _busy(path, e) from None
    finally:
        os.close(dir_fd)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        os.close(fd)
        raise SigningKeyProblem(
            f"the signing key {path} is owned by uid {st.st_uid} with mode "
            f"{stat.S_IMODE(st.st_mode):04o}; it must be root's, mode 0600",
            f"fix it: sudo chown root:root {path} && sudo chmod 0600 {path}")
    data = _read_limited(fd, KEY_LIMIT, path)
    try:
        return public_from_ssh_blob(ssh_signing.private_key_public_blob(data))
    except (ValueError, SignatureRefused):   # never the error's text: it may quote the file
        raise SigningKeyProblem(f"the signing key {path} is not an unencrypted OpenSSH Ed25519 "
                                f"key", f"remove it, then: {ROTATE}") from None


def _record_from(doc: Any, path: Path) -> PublicRecord:
    def bad(what: str) -> SigningKeyProblem:
        return SigningKeyProblem(f"{path} {what}", f"restore it from your recovery notes, or "
                                                   f"remove it and run (the box gets a new ID): "
                                                   f"{ROTATE}")
    if not isinstance(doc, dict):
        raise bad("is not a JSON object")
    if doc.get("v") != FORMAT_VERSION:
        raise SigningKeyProblem(f"{path} has an unknown format version", NEWER_RELEASE)
    if set(doc) != {"v", "box", "public_key", "created", "retired"}:
        raise bad("does not hold exactly v, box, public_key, created and retired")
    if not isinstance(doc["box"], str) or not BOX_ID.fullmatch(doc["box"]):
        raise bad("has a box ID that is not 26 base32 characters")
    if not isinstance(doc["created"], str) or not UTC_TIME.fullmatch(doc["created"]):
        raise bad("has a created time that is not UTC to the second")
    retired = doc["retired"]
    if not isinstance(retired, list) or not all(
            isinstance(r, dict) and set(r) == {"key", "retired_at", "distrusted"}
            and isinstance(r["retired_at"], str) and UTC_TIME.fullmatch(r["retired_at"])
            and type(r["distrusted"]) is bool for r in retired):
        raise bad("has retired keys not in the form {key, retired_at, distrusted}")
    try:
        for text in [doc["public_key"]] + [r["key"] for r in retired]:
            parse_key_text(text)
    except (SignatureRefused, TypeError):
        raise bad("holds a key that is not a signing key's text") from None
    return PublicRecord(box=doc["box"], public_key=doc["public_key"], created=doc["created"],
                        retired=tuple(RetiredKey(r["key"], r["retired_at"], r["distrusted"])
                                      for r in retired))


def read_record(paths: BoxPaths) -> PublicRecord:
    """The public record. Refused unless root's (or the reader's own) and
    writable by nobody else. Raises SigningKeyProblem (FileNotFoundError
    when there is none)."""
    path = paths.backup_signing_record
    try:
        fd = open_regular_nofollow(path, os.O_RDONLY)
    except NotPlainFileError:
        raise SigningKeyProblem(f"{path} is a link, or not a plain file with one link",
                                f"remove it, then: {ROTATE}") from None
    except OSError as e:
        raise _busy(path, e) from None
    st = os.fstat(fd)
    if st.st_uid not in (0, os.geteuid()) or stat.S_IMODE(st.st_mode) & 0o022:
        os.close(fd)
        raise SigningKeyProblem(
            f"{path} is owned by uid {st.st_uid} with mode {stat.S_IMODE(st.st_mode):04o}; it "
            f"must be root's, mode 0640", f"fix it: sudo chown root:deploy {path} && "
                                          f"sudo chmod 0640 {path}")
    data = _read_limited(fd, RECORD_LIMIT, path)
    try:
        doc = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        doc = None
    return _record_from(doc, path)


def load_signer(paths: BoxPaths) -> tuple[PublicKey, PublicRecord]:
    """The key's public half and its record, which must name it. Raises
    SigningKeyProblem."""
    key = load_private_key(paths)
    try:
        record = read_record(paths)
    except FileNotFoundError:
        raise SigningKeyProblem(
            f"the signing key ({key.fingerprint}) has no public record "
            f"{paths.backup_signing_record}", f"restore the record, or start a new key: "
                                              f"{ROTATE}") from None
    if key.text != record.public_key:
        raise SigningKeyProblem(
            f"the signing key ({key.fingerprint}) is not the one "
            f"{paths.backup_signing_record} names "
            f"({parse_key_text(record.public_key).fingerprint})",
            f"restore the matching record or key, or start a new key: {ROTATE}")
    return key, record


def _remove(dir_fd: int, name: str) -> None:
    with suppress(FileNotFoundError):
        os.unlink(name, dir_fd=dir_fd)


def _new_key(paths: BoxPaths) -> PublicKey:
    """A new key made by ssh-keygen under a temporary name in the signing
    directory, synced and renamed over the key (the .pub it also writes is
    removed): the old key, if any, is replaced at once, never half-written."""
    temp = f".new-{os.urandom(6).hex()}"
    dir_fd = _open_signing_dir(paths)
    try:
        ssh_signing.generate(paths.signing_dir / temp)
        _remove(dir_fd, f"{temp}.pub")
        fd = open_regular_nofollow(Path(temp), os.O_RDONLY, dir_fd=dir_fd)
        try:
            os.fsync(fd)
        except OSError:
            os.close(fd)
            raise
        blob = ssh_signing.private_key_public_blob(
            _read_limited(fd, KEY_LIMIT, paths.signing_dir / temp))
        os.rename(temp, paths.backup_signing_key.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
        return public_from_ssh_blob(blob)
    except BaseException:
        _remove(dir_fd, temp)
        _remove(dir_fd, f"{temp}.pub")
        raise
    finally:
        os.close(dir_fd)


def _write_record(paths: BoxPaths, record: PublicRecord) -> None:
    """After the key: a run cut between them leaves a mismatch that
    load_signer names, and rotate repairs it."""
    config_fd = open_dir_path(paths.config)
    try:
        group = os.fstat(config_fd).st_gid   # config/ is root:deploy
    finally:
        os.close(config_fd)
    atomic_write_bytes(paths.backup_signing_record, record.to_json(), mode=0o640,
                       owner=(os.geteuid(), group))


@contextmanager
def _key_lock(paths: BoxPaths) -> Iterator[None]:
    """Make config/signing/ (0700) if absent and hold its lock: two installs
    (or an install and a rotate) at once must not pair one run's record
    with the other's key. The lock file is in the checked root-only
    directory, so nobody else can swap it."""
    try:
        mkdir_nofollow(paths.signing_dir, 0o700)
    except FileExistsError:
        pass
    dir_fd = _open_signing_dir(paths)
    try:
        fd = open_regular_nofollow(Path(LOCK_NAME), os.O_CREAT | os.O_RDWR, 0o600, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _present(paths: BoxPaths) -> tuple[bool, bool]:
    """(key present, record present). Anything at the key's name, a link
    included, counts as present."""
    dir_fd = _open_signing_dir(paths)
    try:
        key_there = lstat_beneath(dir_fd, paths.backup_signing_key.name) is not None
    finally:
        os.close(dir_fd)
    config_fd = open_dir_path(paths.config)
    try:
        record_there = lstat_beneath(config_fd, paths.backup_signing_record.name) is not None
    finally:
        os.close(config_fd)
    return key_there, record_there


def ensure(paths: BoxPaths) -> EnsureResult:
    """Make the key and record when neither exists (a new box ID); accept
    both when they match; refuse anything else, touching nothing.
    Raises SigningKeyProblem."""
    with _key_lock(paths):
        return _ensure(paths)


def _ensure(paths: BoxPaths) -> EnsureResult:
    key_there, record_there = _present(paths)
    if not key_there and not record_there:
        key = _new_key(paths)
        record = PublicRecord(box=new_box_id(), public_key=key.text, created=utc_text(),
                              retired=())
        _write_record(paths, record)
        return EnsureResult(created=True, record=record)
    if record_there and not key_there:
        record = read_record(paths)
        raise SigningKeyProblem(
            f"the signing key is lost: {paths.backup_signing_record} names key "
            f"{parse_key_text(record.public_key).fingerprint}, but "
            f"{paths.backup_signing_key} is missing", f"start a new key: {ROTATE}")
    return EnsureResult(created=False, record=load_signer(paths)[1])


def rotate(paths: BoxPaths, *, distrust_old: bool) -> PublicRecord:
    """A new key under the same box ID (a new one when there is no record).
    The record's key is retired: still trusted at restore, unless
    `distrust_old`. Earlier retired keys keep their standing."""
    with _key_lock(paths):
        return _rotate(paths, distrust_old)


def _rotate(paths: BoxPaths, distrust_old: bool) -> PublicRecord:
    try:
        old: PublicRecord | None = read_record(paths)
    except FileNotFoundError:
        old = None
    key = _new_key(paths)
    now = utc_text()
    retired = () if old is None else old.retired + (
        RetiredKey(old.public_key, now, distrust_old),)
    record = PublicRecord(box=old.box if old else new_box_id(), public_key=key.text,
                          created=now, retired=retired)
    _write_record(paths, record)
    return record


def trusted_keys(paths: BoxPaths, extra: Sequence[str]) -> dict[str, PublicKey]:
    """Every key a restore here trusts, by key text: this box's, its retired
    keys not distrusted, the operator's `backup_signing.trusted` and `extra`
    (one run's --trust-key). Raises SigningKeyProblem, ConfigError, or
    SignatureRefused for an `extra` that is not a key."""
    record = read_record(paths)
    texts = [record.public_key] + [r.key for r in record.retired if not r.distrusted]
    texts += [t.key for t in signing_settings(load_config(paths, reads=(BLOCK,))).trusted]
    texts += list(extra)
    return {text: parse_key_text(text) for text in texts}
