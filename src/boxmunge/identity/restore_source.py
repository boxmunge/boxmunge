# SPDX-License-Identifier: Apache-2.0
"""What a realm restore restores from: a stored snapshot, the journal copies a
rebuilt box needs, and the journal head finalise is checked against.

With an off-box destination configured, a restore always reads the off-box
head and the latest journal copies (the realm's and the instance's), and
the newer of the box's and the off-box one is used: a box rolled back to an
older image has older local copies. Every off-box record is signed
(offbox_seal) and checked before anything is used: `survey` reads and
checks them without the store lock (a bad snapshot record is skipped with a
warning; a bad head or journal copy refuses), the restore asks the owner its
questions, and only then, under the lock, `apply` downloads the payloads
(each checked against the signed hash). Nothing on the box is overwritten: missing
snapshots, heads and journals land in the store, and a journal copy newer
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
from boxmunge.identity.root_dir import RootDir, RootDirError


class SourceRefused(Exception):
    """No usable snapshot or journal copy: (message with the fix)."""


@dataclass
class View:
    """The checked off-box records for one realm's restore."""
    snapshots: list[Opened] = field(default_factory=list)   # only those the box lacks
    head: Opened | None = None
    instance_head: Opened | None = None     # the instance journal's
    journals: dict[str, Opened] = field(default_factory=dict)   # owner -> latest.jsonl's record
    warnings: list[str] = field(default_factory=list)          # snapshot records skipped

    def untrusted(self) -> set[tuple[str, str]]:
        every = self.snapshots + list(self.journals.values()) + [h for h in (self.head, self.instance_head) if h]
        return {(o.signer, o.box) for o in every if not o.trusted}


def _open(offbox: Offbox, sealer: Sealer, rel: str, kind: str, owner: str) -> Opened:
    opened = sealer.unseal(download_bytes(offbox, rel, ENVELOPE_LIMIT), rel)
    record = check_record(kind, opened.record, f"The off-box record {rel}")
    name = rel.rpartition("/")[2].removesuffix(".json")
    if record["realm"] != owner or (not kind.endswith("head") and (record["file"] != name or opened.payload is None)):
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
                # One bad snapshot record is skipped, so a planted one can't block a rebuild's
                # restore from the good ones; a bad head or journal copy still stops it.
                try:
                    view.snapshots.append(_open(offbox, sealer, f"{realm}/snapshots/{name}", "snapshot", realm))
                except (SealRefused, RootDirError) as exc:
                    view.warnings.append(f"Skipped the off-box snapshot record {name}: {exc}")
    if "head.json" in offbox.names(realm):
        view.head = _open(offbox, sealer, f"{realm}/head.json", "head", realm)
    if "head.json" in offbox.names(INSTANCE):
        view.instance_head = _open(offbox, sealer, f"{INSTANCE}/head.json", "instance-head", INSTANCE)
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
    if view.instance_head is not None:
        off = view.instance_head.record
        if store.raise_instance_head(off["seq"], off["hash"], off["at"]):
            fetched.append(f"{INSTANCE}/head.json")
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


def candidates(store: Store, view: View, realm: str) -> list[dict]:
    """The realm's snapshot records on the box and those off-box the box lacks, oldest first."""
    have = {r["file"] for r in store.snapshot_records(realm)}
    return sorted(store.snapshot_records(realm) + [o.record for o in view.snapshots if o.record["file"] not in have],
                  key=lambda r: (r["taken_at"], r["file"]))


def _unfit(record: dict, readable: int, cut: int | None) -> str | None:
    """Why this restore can't use the snapshot, as a clause after its name; None when it can."""
    if record["store_schema"] > readable:
        return f"holds store schema {record['store_schema']}, newer than this identity service reads ({readable})"
    if cut is None:
        return None
    if "taken_seq" not in record:
        return ("was made before snapshots recorded their place in the journal, so it can't be shown to be from "
                "before the cut")
    if record["taken_seq"] is None:
        return "can't be shown to be from before the cut: its place in the journal isn't known"
    if record["taken_seq"] > cut:
        return f"was taken at journal entry {record['taken_seq']}, after the cut at entry {cut}"
    return None


def pick_snapshot(records: list[dict], realm: str, name: str | None, readable: int,
                  cut: int | None = None) -> tuple[dict, list[str]]:
    """(the snapshot record, lines naming the newer snapshots passed over): `name` (the file
    as `identity restore <realm>` lists it), or the newest pre-upgrade snapshot that fits
    when `name` is None. `readable` is the running identity service's store schema:
    a snapshot with a newer one would come back store_too_new, so it is never picked. A
    switch back to an older image normally snapshots the realm first, so the newest pre-upgrade
    snapshot can hold data the older image can't read; the one before it is the restore point.
    With `cut` (--incident-cut) the snapshot must have been taken at or before that entry:
    finalise refuses any other, and the realm would stay paused."""
    if name is None:
        pre = [r for r in records if r["kind"] == "pre-upgrade"]
        if not pre:
            raise SourceRefused(f"Realm {realm} has no pre-upgrade snapshot on this box or off-box. List its "
                                f"snapshots with: sudo boxmunge-server identity restore {realm}")
        usable = [r for r in pre if _unfit(r, readable, cut) is None]
        if not usable:
            instead = _instead(records, realm, readable, cut)
            if all(r["store_schema"] > readable for r in pre):
                raise SourceRefused(f"Every pre-upgrade snapshot of realm {realm} holds data newer than this "
                                    f"identity service reads (store schema {readable}). {instead}")
            raise SourceRefused(f"No pre-upgrade snapshot of realm {realm} can be restored with --incident-cut "
                                f"{cut}: {pre[-1]['file']}, the newest, {_unfit(pre[-1], readable, cut)}. {instead}")
        record = usable[-1]
        passed = [f"Passed over {r['file']} (taken {r['taken_at']}): it {_unfit(r, readable, cut)}."
                  for r in pre[pre.index(record) + 1:]]
        return record, passed
    for record in records:
        if name in (record["file"], record["file"] + ".age"):
            why = _unfit(record, readable, cut)
            if why is not None:
                raise SourceRefused(f"Snapshot {record['file']} {why}, so the realm would stay paused after "
                                    f"restoring it. {_instead(records, realm, readable, cut)}")
            return record, []
    raise SourceRefused(f"Realm {realm} has no snapshot {name}. List its snapshots with: sudo boxmunge-server "
                        f"identity restore {realm}")


def _instead(records: list[dict], realm: str, readable: int, cut: int | None) -> str:
    """What to restore instead: the newest snapshot that fits."""
    read = [r for r in records if r["store_schema"] <= readable]
    if not read:
        return (f"No snapshot of realm {realm} is old enough for it. Upgrade boxmunge so the identity service "
                f"reads the realm's data again.")
    usable = [r for r in read if _unfit(r, readable, cut) is None]
    if usable:
        r = usable[-1]
        which = "The newest snapshot it reads" if cut is None else "The newest snapshot that fits the cut"
        option = "" if cut is None else f" --incident-cut {cut}"
        return (f"{which} is {r['file']} ({r['kind']}, taken {r['taken_at']}): sudo "
                f"boxmunge-server identity restore {realm} {r['file']}{option}")
    places = [r["taken_seq"] for r in read if r.get("taken_seq") is not None]
    lowest = f" The lowest cut any of them allows is {min(places)}." if places else ""
    return (f"No snapshot of realm {realm} can be restored with that cut.{lowest} A restore without "
            f"--incident-cut replays everything journaled since the snapshot.")


def _lowest_cut(record: dict) -> str:
    if "taken_seq" not in record:
        return "no --incident-cut: made before snapshots recorded their place in the journal"
    if record["taken_seq"] is None:
        return "no --incident-cut: its place in the journal isn't known"
    return f"lowest --incident-cut {record['taken_seq']}"


def listing(records: list[dict]) -> list[str]:
    return [f"  {r['file']}  ({r['kind']}, taken {r['taken_at']}, journal entry {r['journal_head']['seq']}, "
            f"{_lowest_cut(r)}, store schema {r['store_schema']})" for r in reversed(records)]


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


def _parsed(plain_fd: int):
    """The decrypted journal copy, parsed from the start and left at offset 0; None when it isn't one."""
    from boxmunge.identity.backup_state import JOURNAL_LIMIT
    from boxmunge.identity.journal_copies import JournalCopyError, parse
    chunks, size = [], 0
    while chunk := os.read(plain_fd, 1 << 20):
        chunks.append(chunk)
        size += len(chunk)
        if size > JOURNAL_LIMIT:
            return None
    os.lseek(plain_fd, 0, os.SEEK_SET)
    try:
        return parse(b"".join(chunks), "journal copy")
    except JournalCopyError:
        return None


def holds(plain_fd: int, head: tuple[int, str]) -> bool:
    """The decrypted journal copy holds the entry `head` (seq, hash)."""
    parsed = _parsed(plain_fd)
    return parsed is not None and (head[0] == 0 or parsed.hashes.get(head[0]) == head[1])


def extends(plain_fd: int, head: tuple[int, str]) -> int | None:
    """The copy's last seq when it holds `head` (seq, hash) and goes past it; else None."""
    parsed = _parsed(plain_fd)
    if parsed is None or parsed.last_seq <= head[0]:
        return None
    return parsed.last_seq if head[0] == 0 or parsed.hashes.get(head[0]) == head[1] else None


def newest_journal(store: Store, owner: str) -> tuple[RootDir, dict] | None:
    """The newest journal copy the box holds: its own latest, or a newer one a restore fetched."""
    own = latest_journal(store, owner)
    fetched = store.fetched_records(owner)
    if fetched and (own is None or fetched[-1]["last_seq"] > own["last_seq"]):
        return store.fetched(owner), fetched[-1]
    return (store.journals(owner), own) if own else None
