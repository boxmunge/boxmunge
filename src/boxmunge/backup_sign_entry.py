# SPDX-License-Identifier: Apache-2.0
"""The root backup signer: python -I -m boxmunge.backup_sign_entry.

Reached only through /opt/boxmunge/bin/boxmunge-backup-sign (root's, written
by install.sh), by deploy through sudo or by a root caller directly
(signer_client). It is not a CLI verb: a small module keeps root's import
surface small. Exactly one of:

    check                                   key, record and ssh-keygen usable
                                            (a probe is signed and verified):
                                            prints {"box", "fingerprint", "public_key"}
    sign <project> <temp-name> <final-name> prints the sidecar for the temp

It trusts nothing from its caller but the names, and checks those: the
project's name (validate_storage_project_name, so the self-test's too); the temp's
name (`.encrypt-<12 hex>.tmp`, as backup's mkstemp_beneath makes it); the
final name, which must parse as this project's snapshot and not exist yet.
projects/<p>/backups/ is reached by descriptors that follow no link, and the
scope `project:<p>` comes from that walk, never from an argument. The temp
is opened beneath it no-follow and non-blocking and must be a regular file
with one link, owned by the platform owner (the owner of projects/), within
backup_signing.max_size; it is hashed from that descriptor under a time
limit. The signer writes nothing but its log line, never reads stdin and
takes no lock (the caller holds the project's). The caller writes the
sidecar.

Who may ask: euid 0 always (the wrapper runs as root). No SUDO_UID means a
root caller (root callers drop SUDO_* first: signer_client.root_env).
Otherwise SUDO_UID must be all digits: deploy (the platform owner) reaches
the signer only through its exact sudoers entries, and any other account
that can sudo to it (the supervisor) can be root anyway. The log line names
the SUDO_UID. In v1 every caller may sign any project scope.

Every refusal is one stderr line, `boxmunge-backup-sign: <reason>: <what>`,
and an exit code from SignerExit.

adopt() signs a snapshot published before this box signed its snapshots,
with the same checks on the published file. It is root's alone and runs in
process (backup_adopt, at the upgrade that introduces signing): it has no
argv form, so neither the wrapper nor deploy's sudo rule reaches it.
"""
from __future__ import annotations

import enum
import hashlib
import json
import os
import re
import stat
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from boxmunge import ssh_signing
from boxmunge.backup import AHEAD_SLACK, parse_snapshot, snapshot_time
from boxmunge.backup_signing import (
    FORMAT_VERSION, NAMESPACE, PublicKey, Statement, canonical, encode_sidecar, project_scope,
    time_limit,
)
from boxmunge.backup_signing_config import BLOCK, signing_settings
from boxmunge.backup_signing_key import (
    ROTATE, PublicRecord, SigningKeyProblem, load_signer, utc_text,
)
from boxmunge.config import ConfigError, load_config
from boxmunge.fs_nofollow import NotPlainFileError, open_regular_nofollow
from boxmunge.fs_tree import lstat_beneath
from boxmunge.fs_walk import descend, open_dir_path, running_as_root
from boxmunge.log import log_file_only, log_operation, log_warning
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_storage_project_name

PROG = "boxmunge-backup-sign"
COMPONENT = "backup-sign"
# `check` signs a probe in its own namespace: never a backup signature.
CHECK_NAMESPACE = "boxmunge-backup-check-v1"
TEMP_NAME = re.compile(r"\.encrypt-[0-9a-f]{12}\.tmp")
# A plain name: never option-like (a leading "-") or hidden (a leading "."),
# except the temp name's own form.
_ARG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}|\.encrypt-[0-9a-f]{12}\.tmp")
_UID = re.compile(r"[0-9]{1,10}")
CHUNK = 1024 * 1024
Identity = list[int]   # identity(): dev, ino, size, ctime_ns


class SignerExit(enum.IntEnum):
    OK = 0
    USAGE = 64
    REFUSED_INPUT = 65
    IO = 74
    TIMEOUT = 75
    CALLER_REFUSED = 77
    KEY = 78
    CONFIG = 79


class Refused(Exception):
    def __init__(self, code: SignerExit, reason: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason


@dataclass(frozen=True)
class Caller:
    kind: str   # "root", "deploy", or "sudo" (another account that can sudo)
    uid: int


def caller(env: Mapping[str, str], euid: int, owner_uid: int) -> Caller:
    """Who asked, from the environment the wrapper passed. Raises Refused."""
    if euid != 0:
        raise Refused(SignerExit.CALLER_REFUSED, "not-root",
                      f"the signer runs as root (euid is {euid}); run it through sudo")
    sudo_uid = env.get("SUDO_UID")
    if sudo_uid is None:
        return Caller("root", 0)
    if not _UID.fullmatch(sudo_uid):
        raise Refused(SignerExit.CALLER_REFUSED, "caller-refused",
                      "SUDO_UID is not a user ID")
    uid = int(sudo_uid)
    if uid == 0:
        return Caller("root", 0)
    # deploy arrives only through its exact sudoers entries; any other account
    # that can run this through sudo can be root anyway (the supervisor).
    return Caller("deploy" if uid == owner_uid else "sudo", uid)


def _check_args(argv: list[str]) -> None:
    """The shape first, so `--help` (or any wrong shape) gets the usage line;
    then each argument of a `sign` must be a plain name."""
    if not (argv == ["check"] or (len(argv) == 4 and argv[0] == "sign")):
        raise Refused(SignerExit.USAGE, "usage",
                      f"{PROG} check | {PROG} sign <project> <temp-name> <final-name>")
    for arg in argv:
        if not _ARG.fullmatch(arg):
            raise Refused(SignerExit.USAGE, "usage", "an argument is not a plain ASCII name")


def _backups_dir(projects_fd: int, project: str, paths: BoxPaths) -> int:
    try:
        return descend(projects_fd, [project, "backups"], paths.projects)
    except FileNotFoundError:
        raise Refused(SignerExit.REFUSED_INPUT, "no-backups-dir",
                      f"{paths.project_backups(project)} does not exist") from None
    except OSError as e:
        raise Refused(SignerExit.REFUSED_INPUT, "not-plain-dir",
                      f"{paths.project_backups(project)} or a directory above it is a link "
                      f"or not a directory ({e.strerror})") from None


def _open_plain(backups_fd: int, name: str, where: Path, missing: str) -> int:
    """The file `name` beneath backups/, opened no-follow and non-blocking;
    `missing` is the reason code when there is none."""
    try:
        return open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=backups_fd)
    except FileNotFoundError:
        raise Refused(SignerExit.REFUSED_INPUT, missing, f"{where} does not exist") from None
    except NotPlainFileError:
        raise Refused(SignerExit.REFUSED_INPUT, "not-plain-file",
                      f"{where} is a link, a FIFO, a directory or a file with another "
                      f"hard link") from None


def _checked(fd: int, where: Path, owner: int, max_size: int) -> os.stat_result:
    """The open file's stat, once it is a regular file with one link, the
    platform owner's and within max_size. Raises Refused."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise Refused(SignerExit.REFUSED_INPUT, "not-plain-file",
                      f"{where} is not a regular file with one link")
    if st.st_uid != owner:
        raise Refused(SignerExit.REFUSED_INPUT, "wrong-owner",
                      f"{where} is owned by uid {st.st_uid}, not the platform owner "
                      f"(uid {owner})")
    if st.st_size > max_size:
        raise Refused(SignerExit.REFUSED_INPUT, "oversize",
                      f"{where} is {st.st_size} bytes, over {BLOCK}.max_size "
                      f"({max_size} bytes); raise it in boxmunge.yml if the snapshot "
                      f"is genuine")
    return st


def _hash(fd: int, size: int, max_size: int, where: Path, until: float | None = None) -> str:
    """sha256 of exactly `size` bytes read from `fd` before the time limit
    (or `until`, a time.monotonic() value, if that comes first)."""
    deadline = time.monotonic() + time_limit(size)
    if until is not None:
        deadline = min(deadline, until)
    digest, total = hashlib.sha256(), 0
    while chunk := os.read(fd, CHUNK):
        total += len(chunk)
        if total > min(size, max_size):
            break
        digest.update(chunk)
        if time.monotonic() > deadline:
            raise Refused(SignerExit.TIMEOUT, "timeout",
                          f"hashing {where} ran past its time limit "
                          f"({time_limit(size):.0f} seconds at most)")
    if total != size:
        raise Refused(SignerExit.REFUSED_INPUT, "changed",
                      f"{where} changed size while it was being signed")
    return digest.hexdigest()


def _sign(paths: BoxPaths, names: list[str], projects_fd: int, max_size: int,
          who: Caller) -> bytes:
    project, temp, final = names
    try:
        validate_storage_project_name(project)
    except InvalidProjectName:
        raise Refused(SignerExit.REFUSED_INPUT, "bad-project",
                      "the project name is not a valid project name") from None
    if not TEMP_NAME.fullmatch(temp):
        raise Refused(SignerExit.REFUSED_INPUT, "bad-temp-name",
                      "the temp name is not one backup's encryption makes "
                      "(.encrypt-<12 hex>.tmp)")
    if parse_snapshot(Path(final), project) is None:
        raise Refused(SignerExit.REFUSED_INPUT, "bad-final-name",
                      f"the final name is not a snapshot name of project {project}")
    owner = os.fstat(projects_fd).st_uid
    backups_fd = _backups_dir(projects_fd, project, paths)
    where = paths.project_backups(project) / temp
    try:
        if lstat_beneath(backups_fd, final) is not None:
            raise Refused(SignerExit.REFUSED_INPUT, "final-exists",
                          f"{paths.project_backups(project) / final} already exists")
        fd = _open_plain(backups_fd, temp, where, "no-temp")
    finally:
        os.close(backups_fd)
    try:
        st = _checked(fd, where, owner, max_size)
        key, record = _load_signer(paths)
        sha256 = _hash(fd, st.st_size, max_size, where)
    finally:
        os.close(fd)
    now = utc_text()
    stmt = Statement(v=FORMAT_VERSION, scope=project_scope(project), name=final, sha256=sha256,
                     size=st.st_size, box=record.box, created=now, adopted=False, signed_at=now)
    text = canonical(stmt)
    sidecar = encode_sidecar(text, key, _signature(paths, key, text.encode("ascii"), NAMESPACE))
    log_operation(COMPONENT, f"signed {final} for {who.kind} (uid {who.uid})", paths,
                  project=project, detail={"sha256": sha256, "size": st.st_size,
                                           "sudo_uid": who.uid})
    return sidecar


def identity(st: os.stat_result) -> Identity:
    """What adoption takes a file to be: its device, inode, size and ctime.
    ctime moves with a write, a rename onto it or a chown, and cannot be set
    by hand. Not with every write, though: Linux keeps ctime to the kernel's
    tick (a few ms), so a write in the same tick goes unseen, and a store
    through mmap to an already dirty page moves it only at writeback (tens
    of seconds). Such a write either tears the hash, which fails closed at
    restore, or gets signed bytes deploy wrote just after the listing, which
    it could as well have put there before the upgrade."""
    return [st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns]


def adopt(paths: BoxPaths, backups_fd: int, project: str, name: str, owner: int,
          upgraded_at: datetime, expect: Identity, until: float | None = None,
          ) -> tuple[bytes, Statement]:
    """The sidecar for a snapshot already published in the project's
    backups/ (open at `backups_fd`, reached with no link followed), and its
    statement: `adopted` true, `created` the time in its name.

    Root's alone, in process: backup_adopt calls it at the upgrade that
    introduces signing (`upgraded_at`) and from root's check-all. It has no
    argv form, so no sudo rule reaches it. The checks are sign's, on the
    published file: a regular file with one link, `owner`'s, within
    backup_signing.max_size, hashed from the descriptor opened. That
    descriptor must be the file `expect` names (identity(), as the caller
    listed or recorded it), and its size and ctime must not move while it
    is hashed: a file swapped in or rewritten meanwhile is refused. Its name
    is this project's snapshot's, for a real time no later than the upgrade
    (AHEAD_SLACK allowed): a name dated later would be restore's default
    pick until that time came. Hashing stops at `until` (time.monotonic())
    if that comes before its own limit. It signs the bytes there now: that is what
    adoption endorses. Writes nothing; the caller publishes the sidecar and
    logs it. Raises Refused (REFUSED_INPUT for the file's own problems; any
    other code is the box's: the key, the config, I/O)."""
    if not running_as_root():
        raise Refused(SignerExit.CALLER_REFUSED, "not-root", "only root adopts snapshots")
    where = paths.project_backups(project) / name
    taken = snapshot_time(Path(name), project)
    if taken is None:
        raise Refused(SignerExit.REFUSED_INPUT, "bad-final-name",
                      f"{where} is not named as a snapshot of project {project} taken at a "
                      f"real time")
    if taken - upgraded_at > AHEAD_SLACK:
        raise Refused(SignerExit.REFUSED_INPUT, "future-name",
                      f"{where} is named for {utc_text(taken)}, after the upgrade "
                      f"({utc_text(upgraded_at)}): adopted, it would be restore's newest "
                      f"snapshot until then")
    max_size = _max_size(paths)
    fd = _open_plain(backups_fd, name, where, "gone")
    try:
        st = _checked(fd, where, owner, max_size)
        if identity(st) != list(expect):
            raise Refused(SignerExit.REFUSED_INPUT, "changed",
                          f"{where} is not the file listed for adoption: replaced or "
                          f"rewritten since")
        key, record = _load_signer(paths)
        sha256 = _hash(fd, st.st_size, max_size, where, until)
        if identity(os.fstat(fd)) != identity(st):
            raise Refused(SignerExit.REFUSED_INPUT, "changed",
                          f"{where} was written to while it was being signed")
    finally:
        os.close(fd)
    stmt = Statement(v=FORMAT_VERSION, scope=project_scope(project), name=name, sha256=sha256,
                     size=st.st_size, box=record.box, created=utc_text(taken), adopted=True,
                     signed_at=utc_text())
    text = canonical(stmt)
    sidecar = encode_sidecar(text, key, _signature(paths, key, text.encode("ascii"), NAMESPACE))
    return sidecar, stmt


def _load_signer(paths: BoxPaths) -> tuple[PublicKey, PublicRecord]:
    try:
        return load_signer(paths)
    except SigningKeyProblem as e:
        raise Refused(SignerExit.KEY, "key", str(e)) from None


def _signature(paths: BoxPaths, key: PublicKey, message: bytes, namespace: str) -> str:
    """ssh-keygen's signature of `message` by the key file, checked against
    the record's key before anything is printed."""
    try:
        sig = ssh_signing.sign(paths.backup_signing_key, message, namespace)
        if not ssh_signing.verify(key.ssh_line, sig, message, namespace):
            raise Refused(SignerExit.KEY, "key", f"{paths.backup_signing_key} made a signature "
                          f"its own public key does not verify; start a new key: {ROTATE}")
    except ssh_signing.SshKeygenError as e:
        raise Refused(SignerExit.KEY, "ssh-keygen", str(e)) from None
    return sig


def _max_size(paths: BoxPaths) -> int:
    try:
        return signing_settings(load_config(paths, reads=(BLOCK,))).max_size
    except ConfigError as e:
        raise Refused(SignerExit.CONFIG, "config", str(e)) from None


def run(argv: list[str], env: Mapping[str, str], paths: BoxPaths, euid: int) -> int:
    """The signer, its inputs given. Output on stdout; on stderr exactly one
    line for a refusal and nothing otherwise (the log gets the rest)."""
    with log_file_only(paths):
        return _run(argv, env, paths, euid)


def _run(argv: list[str], env: Mapping[str, str], paths: BoxPaths, euid: int) -> int:
    try:
        _check_args(argv)
        try:
            projects_fd = open_dir_path(paths.projects)
        except OSError as e:
            raise Refused(SignerExit.IO, "io", f"cannot open {paths.projects}: {e}") from None
        try:
            who = caller(env, euid, os.fstat(projects_fd).st_uid)
            if argv[0] == "check":
                key, record = _load_signer(paths)
                _signature(paths, key, b"check", CHECK_NAMESPACE)
                sys.stdout.write(json.dumps({"box": record.box, "public_key": key.text,
                                             "fingerprint": key.fingerprint}) + "\n")
            else:
                sidecar = _sign(paths, argv[1:], projects_fd, _max_size(paths), who)
                sys.stdout.buffer.write(sidecar)
            sys.stdout.flush()
        finally:
            os.close(projects_fd)
    except Refused as e:
        print(f"{PROG}: {e.reason}: {e}", file=sys.stderr)
        if e.code != SignerExit.USAGE:
            log_warning(COMPONENT, f"refused ({e.reason}): {e}", paths,
                        detail={"sudo_uid": env.get("SUDO_UID")})
        return e.code
    except OSError as e:
        print(f"{PROG}: io: {e}", file=sys.stderr)
        return SignerExit.IO
    return SignerExit.OK


def main() -> int:
    return run(sys.argv[1:], os.environ, BoxPaths(), os.geteuid())


if __name__ == "__main__":
    sys.exit(main())
