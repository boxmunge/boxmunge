# SPDX-License-Identifier: Apache-2.0
"""Signed snapshots for tests: the box's key and record made as the
installer makes them (backup_signing_key.ensure, so ssh-keygen), and a
sidecar written beside a snapshot as the signer prints it."""
from __future__ import annotations

import hashlib
from pathlib import Path

from boxmunge import backup_signing as bs
from boxmunge import backup_signing_key as bk
from boxmunge import ssh_signing
from boxmunge.paths import BoxPaths

WHEN = "2026-12-01T02:00:05Z"


def signing_box(paths: BoxPaths) -> BoxPaths:
    """This box's signing key and public record (and a boxmunge.yml if the
    test has none: the trusted keys are read from it)."""
    if not paths.config_file.exists():
        paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    bk.ensure(paths)
    return paths


def key_of(key_path: Path) -> bs.PublicKey:
    return bs.public_from_ssh_blob(ssh_signing.private_key_public_blob(key_path.read_bytes()))


def foreign_key(where: Path) -> tuple[Path, bs.PublicKey]:
    """Another box's key: (its private key file, its public key)."""
    ssh_signing.generate(where)
    return where, key_of(where)


def statement(paths: BoxPaths, project: str, name: str, *, data: bytes | None = None,
              **over: object) -> bs.Statement:
    """What the signer states about backups/<name> as it is now."""
    if data is None:
        data = (paths.project_backups(project) / name).read_bytes()
    fields: dict[str, object] = dict(
        v=1, scope=bs.project_scope(project), name=name,
        sha256=hashlib.sha256(data).hexdigest(), size=len(data),
        box=bk.read_record(paths).box, created=WHEN, adopted=False, signed_at=WHEN)
    fields.update(over)
    return bs.Statement(**fields)  # type: ignore[arg-type]


def sign_snapshot(paths: BoxPaths, project: str, name: str, *, key_path: Path | None = None,
                  **over: object) -> Path:
    """Write backups/<name>.sig for the statement about backups/<name>
    (fields in `over` replace the true ones), signed by this box's key or
    `key_path`. Returns the sidecar's path."""
    stmt = statement(paths, project, name, **over)
    key_path = key_path or paths.backup_signing_key
    raw = bs.encode_sidecar(bs.canonical(stmt), key_of(key_path), bs.sign(key_path, stmt))
    sidecar = paths.project_backups(project) / f"{name}.sig"
    sidecar.write_bytes(raw)
    return sidecar


def sign_unsigned(paths: BoxPaths, project: str) -> None:
    """Sign each of the project's snapshots that has no sidecar, as the
    signer does at backup: for tests whose backup ran without the root
    signer."""
    signing_box(paths)
    for snap in sorted(paths.project_backups(project).glob(f"{project}-*.tar.gz.age")):
        if not (snap.parent / f"{snap.name}.sig").exists():
            sign_snapshot(paths, project, snap.name)
