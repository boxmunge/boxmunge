# SPDX-License-Identifier: Apache-2.0
"""backup-key: the box's backup signing key (backup_signing_key).

    backup-key show [--json]          the public key, fingerprint, box ID and
                                      retired keys (deploy shell allowed)
    backup-key rotate [--distrust-old]  a new key, same box ID (root)
    _backup-key-ensure                make the key on a new box (install.sh)
"""
from __future__ import annotations

import json
import sys
from typing import NoReturn

from boxmunge.backup_signing import NAMESPACE, parse_key_text
from boxmunge.backup_signing_key import (
    PublicRecord, SigningKeyProblem, ensure, read_record, rotate,
)
from boxmunge.commands.argv import parse_args, usage_error
from boxmunge.fs_walk import running_as_root
from boxmunge.log import log_error, log_operation
from boxmunge.paths import BoxPaths

COMMAND = "backup-key"
ENSURE = "_backup-key-ensure"
COMPONENT = "backup-key"


def _fp(text: str) -> str:
    return parse_key_text(text).fingerprint


def _fail(message: str, paths: BoxPaths | None = None) -> NoReturn:
    print(f"ERROR: {message}", file=sys.stderr)
    if paths is not None:
        log_error(COMPONENT, message, paths)
    sys.exit(1)


def _recovery_lines(record: PublicRecord) -> str:
    return (f"Add to your recovery notes, beside backup.key (this key is not secret; keep "
            f"it where the off-site store cannot change it):\n"
            f"  backup signing key: {record.public_key}\n"
            f"  fingerprint:        {_fp(record.public_key)}\n"
            f"  box:                {record.box}\n"
            f"  as OpenSSH sees it: {parse_key_text(record.public_key).ssh_line} "
            f"(ssh-keygen -Y verify, namespace {NAMESPACE})")


def _show(paths: BoxPaths, as_json: bool) -> None:
    try:
        record = read_record(paths)
    except FileNotFoundError:
        _fail(f"{paths.backup_signing_record} does not exist: this box has no signing key "
              f"yet. The installer makes it; to make one now: sudo boxmunge-server "
              f"{ENSURE}")
    except SigningKeyProblem as e:
        _fail(str(e))
    retired = [{"key": r.key, "fingerprint": _fp(r.key), "retired_at": r.retired_at,
                "distrusted": r.distrusted} for r in record.retired]
    if as_json:
        print(json.dumps({"box": record.box, "public_key": record.public_key,
                          "fingerprint": _fp(record.public_key),
                          "ssh_public_key": parse_key_text(record.public_key).ssh_line,
                          "namespace": NAMESPACE, "created": record.created,
                          "retired": retired}, indent=2))
        return
    print(_recovery_lines(record))
    print(f"  in use since:       {record.created}")
    for r in retired:
        standing = "distrusted" if r["distrusted"] else "still trusted at restore"
        print(f"  retired {r['retired_at']}: {r['fingerprint']} ({standing})")


def _rotate(paths: BoxPaths, distrust_old: bool) -> None:
    if not running_as_root():
        _fail("backup-key rotate writes the root-only signing key. Run: sudo boxmunge-server "
              "backup-key rotate" + (" --distrust-old" if distrust_old else ""))
    try:
        record = rotate(paths, distrust_old=distrust_old)
    except (SigningKeyProblem, OSError) as e:
        _fail(f"the signing key was not rotated: {e}", paths)
    old = record.retired[-1] if record.retired else None
    log_operation(COMPONENT, f"signing key rotated to {_fp(record.public_key)}", paths,
                  detail={"retired": _fp(old.key) if old else None,
                          "distrusted": bool(old and old.distrusted)})
    print(f"New signing key {_fp(record.public_key)} for box {record.box}.")
    if old is not None:
        print(f"The old key {_fp(old.key)} is "
              + ("distrusted: snapshots it signed restore only with --trust-key."
                 if old.distrusted else "retired: snapshots it signed still restore."))
    print(_recovery_lines(record))
    print("Take fresh backups now: boxmunge backup-all")


def cmd_backup_key(args: list[str]) -> None:
    parsed = parse_args(COMMAND, args, flags={"--json", "--distrust-old"},
                        min_positional=1, max_positional=1)
    verb = parsed.positional[0]
    paths = BoxPaths()
    if verb == "show" and not parsed.has("--distrust-old"):
        _show(paths, parsed.has("--json"))
    elif verb == "rotate" and not parsed.has("--json"):
        _rotate(paths, parsed.has("--distrust-old"))
    else:
        usage_error(COMMAND, f"unknown form: backup-key {' '.join(args)}")


def cmd_backup_key_ensure(args: list[str]) -> None:
    parse_args(ENSURE, args)
    if not running_as_root():
        _fail(f"{ENSURE} writes the root-only signing key. Run: sudo boxmunge-server {ENSURE}")
    paths = BoxPaths()
    try:
        result = ensure(paths)
    except (SigningKeyProblem, OSError) as e:
        _fail(f"backup signing key: {e}", paths)
    if result.created:
        log_operation(COMPONENT, f"signing key created: {_fp(result.record.public_key)}", paths)
        print(f"Backup signing key created: {_fp(result.record.public_key)}, box "
              f"{result.record.box}.")
    else:
        print(f"Backup signing key present: {_fp(result.record.public_key)}.")
