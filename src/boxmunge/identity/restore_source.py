# SPDX-License-Identifier: Apache-2.0
"""What a realm restore restores from: a stored snapshot, the journal copies a
rebuilt box needs, and the journal head finalise is checked against.

With an off-box destination configured, a restore always reads the off-box
head and the latest journal copies (the realm's and the instance's), and
the newer of the box's and the off-box one is used: a box rolled back to an
older image has older local copies. Every off-box record is signed
(offbox_seal) and checked before anything is used: `survey` reads and
checks them, the restore asks the owner about records signed by a key this
box doesn't trust, and only then `apply` downloads the payloads (each
checked against the signed hash). Nothing on the box is overwritten: missing
snapshots, head and journals land in the store, and a journal copy newer
than the box's own lands beside it in `<owner>/fetched/`.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from boxmunge.identity.backup_store import INSTANCE, Store, check_record
from boxmunge.identity.offbox import Offbox
from boxmunge.identity.offbox_seal import ENVELOPE_LIMIT, Opened, Sealer, SealRefused
from boxmunge.identity.offbox_ship import LATEST, digest_fd, download_bytes, download_digest
from boxmunge.identity.root_dir import RootDir


class SourceRefused(Exception):
    """No usable snapshot or journal copy: (message with the fix)."""


@dataclass
class View:
    """The checked off-box records for one realm's restore."""
    snapshots: list[Opened] = field(default_factory=list)   # only those the box lacks
    head: Opened | None = None
    journals: dict[str, Opened] = field(default_factory=dict)   # owner -> latest.jsonl's record

    def untrusted(self) -> set[tuple[str, str]]:
        every = self.snapshots + list(self.journals.values()) + ([self.head] if self.head else [])
        return {(o.signer, o.box) for o in every if not o.trusted}


def _open(offbox: Offbox, sealer: Sealer, rel: str, kind: str, owner: str) -> Opened:
    opened = sealer.unseal(download_bytes(offbox, rel, ENVELOPE_LIMIT), rel)
    record = check_record(kind, opened.record, f"The off-box record {rel}")
    name = rel.rpartition("/")[2].removesuffix(".json")
    if record["realm"] != owner or (kind != "head" and (record["file"] != name or opened.payload is None)):
        raise SealRefused(f"The off-box record {rel} names {record['realm']}/{record.get('file', 'head')}, not "
                          f"itself, so it is not used. Find out what changed it.")
    return opened


def survey(store: Store, offbox: Offbox, sealer: Sealer, realm: str, *, snapshots: bool = True) -> View:
    """Read and check the off-box records the restore may use (SealRefused for one that fails).
    Snapshot records are read only when the box has none of the realm's."""
    view = View()
    if not offbox.configured:
        return view
    if snapshots and not store.snapshot_records(realm):
        for name in offbox.names(f"{realm}/snapshots"):
            if name.endswith(".json") and not name.startswith("."):
                view.snapshots.append(_open(offbox, sealer, f"{realm}/snapshots/{name}", "snapshot", realm))
    if "head.json" in offbox.names(realm):
        view.head = _open(offbox, sealer, f"{realm}/head.json", "head", realm)
    for owner in (realm, INSTANCE):
        rel = f"{owner}/journal/{LATEST}"
        if LATEST + ".json" not in offbox.names(f"{owner}/journal"):
            continue
        opened = _open(offbox, sealer, rel + ".json", "journal", owner)
        if download_digest(offbox, rel + ".age") != opened.payload:
            raise SealRefused(f"The off-box journal copy {rel}.age isn't the one its signed record names, so it is "
                              f"not used. Find out what changed it.")
        view.journals[owner] = opened
    return view


def _download(offbox: Offbox, rel: str, where: RootDir, name: str, payload: dict, *, replace: bool) -> None:
    with where.new_file(name, replace=replace) as fd:
        offbox.download(rel, fd)
        if digest_fd(fd) != payload:
            raise SealRefused(f"The off-box object {rel} isn't the one its signed record names, so it is not "
                              f"used. Find out what changed it.")


def apply(store: Store, offbox: Offbox, view: View, realm: str) -> list[str]:
    """Download what `view` holds that the box lacks (or holds older); the paths fetched."""
    fetched = []
    where = store.snapshots(realm)
    for opened in view.snapshots:
        stem = opened.record["file"]
        if not where.has(stem + ".age"):
            _download(offbox, f"{realm}/snapshots/{stem}.age", where, stem + ".age", opened.payload, replace=False)
            store.write_snapshot_record(opened.record)
            fetched.append(f"{realm}/snapshots/{stem}")
    if view.head is not None and store.head(realm) is None:
        store.set_head(view.head.record)
        fetched.append(f"{realm}/head.json")
    for owner, opened in view.journals.items():
        local = latest_journal(store, owner)
        rel = f"{owner}/journal/{LATEST}"
        if local is None:
            _download(offbox, rel + ".age", store.journals(owner), LATEST + ".age", opened.payload, replace=False)
            store.write_journal_record(owner, {**opened.record, "role": "latest", "anchor_at": None})
        elif opened.record["last_seq"] > local["last_seq"]:
            _download(offbox, rel + ".age", store.fetched(owner), LATEST + ".age", opened.payload, replace=True)
            store.write_fetched_record(owner, {**opened.record, "role": "latest", "anchor_at": None})
        else:
            continue
        fetched.append(rel)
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


def newest_journal(store: Store, owner: str) -> tuple[RootDir, dict] | None:
    """The newest journal copy the box holds: its own latest, or a newer one a restore fetched."""
    own = latest_journal(store, owner)
    fetched = store.fetched_records(owner)
    if fetched and (own is None or fetched[-1]["last_seq"] > own["last_seq"]):
        return store.fetched(owner), fetched[-1]
    return (store.journals(owner), own) if own else None
