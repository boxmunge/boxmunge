# SPDX-License-Identifier: Apache-2.0
"""What a realm restore restores from: a stored snapshot, the journal copies a
rebuilt box needs, and the off-box journal head finalise is checked against.

On a box whose store lacks them (a rebuilt box), the realm's files and the
instance journal's are fetched from the off-box stream first; nothing that
is already on the box is overwritten.
"""
from __future__ import annotations

import hashlib
import os

from boxmunge.identity.backup_store import INSTANCE, Store
from boxmunge.identity.offbox import Offbox
from boxmunge.identity.root_dir import RootDir


class SourceRefused(Exception):
    """No usable snapshot or journal copy: (message with the fix)."""


def fetch(store: Store, offbox: Offbox, realm: str) -> list[str]:
    """Download the realm's off-box files (and the instance journal's) not on the box yet."""
    if not offbox.configured:
        return []
    fetched = []
    for rel_dir, where in ((f"{realm}/snapshots", store.snapshots(realm)), (f"{realm}/journal", store.journals(realm)),
                           (realm, store.root.child(realm)), (f"{INSTANCE}/journal", store.journals(INSTANCE))):
        have = set(where.names())
        if rel_dir.endswith("/journal") and have:
            continue    # the box's own copies are at least as new
        names = [n for n in offbox.names(rel_dir) if not n.startswith(".")]
        if rel_dir.endswith("/journal"):
            # Off-box keeps every copy; a restore needs only the newest (contract §9.2.3),
            # and the store keeps one latest copy per journal.
            stems = sorted({n.removesuffix(".age").removesuffix(".json") for n in names})
            names = [n for n in names if stems and n.startswith(stems[-1])]
        for name in names:
            if name in have:
                continue
            with where.new_file(name, replace=False) as fd:
                offbox.download(f"{rel_dir}/{name}", fd)
            fetched.append(f"{rel_dir}/{name}")
    return fetched


def pick_snapshot(store: Store, realm: str, name: str | None) -> dict:
    """The snapshot record: `name` (the file as `identity restore <realm>` lists it), or
    the newest pre-upgrade snapshot when `name` is None."""
    records = store.snapshot_records(realm)
    if name is None:
        pre = [r for r in records if r["kind"] == "pre-upgrade"]
        if not pre:
            raise SourceRefused(f"Realm {realm} has no pre-upgrade snapshot on this box or off-box. List its "
                                f"snapshots with: sudo boxmunge-server identity restore {realm}")
        return pre[-1]
    for record in records:
        if name in (record["file"], record["file"] + ".age"):
            return record
    raise SourceRefused(f"Realm {realm} has no snapshot {name}. List its snapshots with: sudo boxmunge-server "
                        f"identity restore {realm}")


def listing(store: Store, realm: str) -> list[str]:
    return [f"  {r['file']}  ({r['kind']}, taken {r['taken_at']}, journal entry {r['journal_head']['seq']})"
            for r in reversed(store.snapshot_records(realm))]


def checked_plain(store: Store, where: RootDir, record: dict) -> int:
    """The decrypted payload, refused unless it is exactly what was recorded."""
    fd = store.open_plain(where, record["file"])
    digest, size = hashlib.sha256(), 0
    while chunk := os.read(fd, 1 << 20):
        digest.update(chunk)
        size += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    if (digest.hexdigest(), size) != (record["sha256"], record["bytes"]):
        os.close(fd)
        raise SourceRefused(f"{where.path / record['file']}.age doesn't decrypt to the file its record names "
                            f"(sha256 or size differs): it was changed or damaged. Nothing was restored. Use "
                            f"another snapshot, or fetch the off-box copy.")
    return fd


def latest_journal(store: Store, owner: str) -> dict | None:
    latest = [r for r in store.journal_records(owner) if r["role"] == "latest"]
    return latest[-1] if latest else None
