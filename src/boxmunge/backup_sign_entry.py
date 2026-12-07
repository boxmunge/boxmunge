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
project's name; the temp's name (`.encrypt-<12 hex>.tmp`, as backup's
mkstemp_beneath makes it); the final name, which must parse as this
project's snapshot and not exist yet. projects/<p>/backups/ is reached by
descriptors that follow no link, and the scope `project:<p>` comes from that
walk, never from an argument. The temp is opened beneath it no-follow and
non-blocking and must be a regular file with one link, owned by the
platform owner (the owner of projects/), within backup_signing.max_size; it
is hashed from that descriptor under a time limit. The signer writes nothing
but its log line, never reads stdin and takes no lock (the caller holds the
project's). The caller writes the sidecar.

Who may ask: euid 0 always (the wrapper runs as root). No SUDO_UID means a
root caller (root callers drop SUDO_* first: signer_client.root_env).
Otherwise SUDO_UID must be all digits: deploy (the platform owner) reaches
the signer only through its exact sudoers entries, and any other account
that can sudo to it (the supervisor) can be root anyway. The log line names
the SUDO_UID. In v1 every caller may sign any project scope.

Every refusal is one stderr line, `boxmunge-backup-sign: <reason>: <what>`,
and an exit code from SignerExit.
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
from pathlib import Path

from boxmunge import ssh_signing
from boxmunge.backup import parse_snapshot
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
from boxmunge.fs_walk import descend, open_dir_path
from boxmunge.log import log_file_only, log_operation, log_warning
from boxmunge.paths import BoxPaths, InvalidProjectName, validate_project_name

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
    for arg in argv:
        if not _ARG.fullmatch(arg):
            raise Refused(SignerExit.USAGE, "usage", "an argument is not a plain ASCII name")
    if argv == ["check"] or (len(argv) == 4 and argv[0] == "sign"):
        return
    raise Refused(SignerExit.USAGE, "usage",
                  f"usage: {PROG} check | {PROG} sign <project> <temp-name> <final-name>")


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


def _open_temp(backups_fd: int, temp: str, where: Path) -> int:
    try:
        return open_regular_nofollow(Path(temp), os.O_RDONLY, dir_fd=backups_fd)
    except FileNotFoundError:
        raise Refused(SignerExit.REFUSED_INPUT, "no-temp", f"{where} does not exist") from None
    except NotPlainFileError:
        raise Refused(SignerExit.REFUSED_INPUT, "not-plain-file",
                      f"{where} is a link, a FIFO, a directory or a file with another "
                      f"hard link") from None


def _hash(fd: int, size: int, max_size: int, where: Path) -> str:
    """sha256 of exactly `size` bytes read from `fd` before the time limit."""
    deadline = time.monotonic() + time_limit(size)
    digest, total = hashlib.sha256(), 0
    while chunk := os.read(fd, CHUNK):
        total += len(chunk)
        if total > min(size, max_size):
            break
        digest.update(chunk)
        if time.monotonic() > deadline:
            raise Refused(SignerExit.TIMEOUT, "timeout",
                          f"hashing {where} took over {time_limit(size):.0f} seconds")
    if total != size:
        raise Refused(SignerExit.REFUSED_INPUT, "changed",
                      f"{where} changed size while it was being signed")
    return digest.hexdigest()


def _sign(paths: BoxPaths, names: list[str], projects_fd: int, max_size: int,
          who: Caller) -> bytes:
    project, temp, final = names
    try:
        validate_project_name(project)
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
        fd = _open_temp(backups_fd, temp, where)
    finally:
        os.close(backups_fd)
    try:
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
