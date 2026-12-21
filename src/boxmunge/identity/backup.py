# SPDX-License-Identifier: Apache-2.0
"""Identity backups: realm snapshots and journal copies, encrypted and shipped.

Runs as root only (the admin socket is root's). A snapshot is always followed
at once by `journal.export` (A1), so every snapshot has a journal copy at
least as new beside it. Files are collected from the identity service's
export directory, checked against the hash and size the op returned,
age-encrypted into the store (backup_store) and removed from the export
directory. Journal copies follow the retention rule in journal_copies.
Everything new is copied off-box when a destination is configured; what
can't be copied yet is listed in the state record and retried next run.
"""
from __future__ import annotations

import hashlib
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE, Store
from boxmunge.identity.journal_copies import (
    JournalCopyError, Verdict, broken_message, judge, parse, prunable_pre_anchor)
from boxmunge.identity.offbox import Offbox, OffboxError
from boxmunge.identity.root_dir import RootDir

DAILY_KEEP = 7
PRE_UPGRADE_GRACE = timedelta(days=14)
JOURNAL_LIMIT = 256 * 1024 * 1024
STATE = "state.json"
SWITCHES = "image-switches.json"
NOT_READY = ("store_too_new", "journal_too_new")


def empty_state() -> dict:
    return {"schema_version": 1, "realms": {}, "last_export_at": None, "unshipped": [], "errors": [],
            "failures": [], "sync_error": None, "offbox": False}


def rfc3339(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _stamp_time(file: str) -> str:
    """The RFC 3339 time of an export file's `<UTC yyyymmddThhmmssZ>` stamp."""
    stamp = file.split(".", 1)[0].rsplit("-", 1)[1]
    return rfc3339(datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc))


def _hash_fd(fd: int) -> tuple[str, int]:
    os.lseek(fd, 0, os.SEEK_SET)
    digest, size = hashlib.sha256(), 0
    while chunk := os.read(fd, 1 << 20):
        digest.update(chunk)
        size += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return digest.hexdigest(), size


def _read_all(fd: int, what: str) -> bytes:
    chunks, size = [], 0
    while chunk := os.read(fd, 1 << 20):
        chunks.append(chunk)
        size += len(chunk)
        if size > JOURNAL_LIMIT:
            raise JournalCopyError(f"{what} is larger than {JOURNAL_LIMIT} bytes")
    os.lseek(fd, 0, os.SEEK_SET)
    return b"".join(chunks)


class CollectError(Exception):
    """An exported file isn't what the identity service said it wrote."""


@dataclass
class Backups:
    paths: object
    idp: AdminClient
    store: Store
    offbox: Offbox
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    errors: list[dict] = field(default_factory=list)       # retention-rule failures this run
    unshipped: list[str] = field(default_factory=list)     # store-relative names not yet off-box

    @property
    def export(self) -> RootDir:
        return RootDir(host_paths.export_dir(self.paths), private=False)

    def _checked_fd(self, file: str, sha256: str, size: int) -> int:
        fd = self.export.open_read(file)
        got = _hash_fd(fd)
        if got != (sha256, size):
            os.close(fd)
            raise CollectError(f"The identity service's export {file} is {got[1]} bytes with sha256 {got[0]}, "
                               f"not the {size} bytes and {sha256} it reported. Nothing was stored. Check "
                               f"boxmunge health, then retry.")
        return fd

    # ---- snapshots ------------------------------------------------------------
    def snapshot(self, realm: str, kind: str, for_pin: str | None = None) -> dict:
        """export.snapshot of one realm, stored and encrypted; journal.export is the caller's next step."""
        result = self.idp.call("export.snapshot", {"realm": realm})
        try:
            fd = self._checked_fd(result["file"], result["sha256"], result["bytes"])
            try:
                name = result["file"].removesuffix(".sqlite") + f"-{result['sha256'][:12]}-{kind}.sqlite"
                self.store.put(self.store.snapshots(realm), name, fd)
            finally:
                os.close(fd)
        finally:
            self.export.remove_name(result["file"], missing_ok=True)
        record = {"file": name, "realm": realm, "realm_id": result["realm_id"], "kind": kind,
                  "taken_at": result["taken_at"], "sha256": result["sha256"], "bytes": result["bytes"],
                  "store_schema": result["store_schema"], "journal_head": result["journal_head"],
                  "for_pin": for_pin}
        self.store.write_snapshot_record(record)
        self.unshipped += [f"{realm}/snapshots/{name}.age", f"{realm}/snapshots/{name}.json"]
        return record

    # ---- journals ---------------------------------------------------------------
    def export_journals(self, names_by_id: dict[str, str]) -> dict[str, dict]:
        """journal.export, then each copy kept by the retention rule; the export dir is
        emptied. Returns each journal owner's exported {seq, hash}, verified or not."""
        result = self.idp.call("journal.export", {})
        exported = {}
        try:
            for f in result["files"]:
                owner = INSTANCE if f["journal"] == "instance" else names_by_id.get(f["journal"], f["journal"])
                self._collect_journal(owner, f)
                exported[owner] = {"seq": f["last_seq"], "hash": f["last_hash"]}
        finally:
            for f in result["files"]:
                self.export.remove_name(f["file"], missing_ok=True)
        return exported

    def _collect_journal(self, owner: str, f: dict) -> None:
        # Export names have one-second stamps: the content hash keeps two copies in one
        # second apart, and an identical copy already kept is not stored twice.
        name = f["file"].removesuffix(".jsonl") + f"-{f['sha256'][:12]}.jsonl"
        if any(r["file"] == name for r in self.store.journal_records(owner)):
            return
        fd = self._checked_fd(f["file"], f["sha256"], f["bytes"])
        try:
            data = _read_all(fd, f["file"])
            parsed = parse(data, f["file"])
            if (parsed.last_seq, parsed.last_hash) != (f["last_seq"], f["last_hash"]):
                raise JournalCopyError(f"{f['file']} ends at entry {parsed.last_seq}, but journal.export "
                                       f"reported {f['last_seq']}")
            where = self.store.journals(owner)
            latest = [r for r in self.store.journal_records(owner) if r["role"] == "latest"]
            if len(latest) > 1:
                raise JournalCopyError(f"{where.path} holds {len(latest)} latest copies")
            previous = latest[0] if latest else None
            verdict = judge(previous, parsed)
            if verdict is Verdict.BROKEN:
                # Evidence: the first copy that broke the rule and the newest; none in between.
                for r in [r for r in self.store.journal_records(owner) if r["role"] == "unverified"][1:]:
                    self.store.remove(where, r["file"])
            self.store.put(where, name, fd)
        finally:
            os.close(fd)
        taken_at = _stamp_time(f["file"])
        record = {"file": name, "journal": f["journal"], "realm": owner, "last_seq": f["last_seq"],
                  "last_hash": f["last_hash"], "sha256": f["sha256"], "bytes": f["bytes"], "taken_at": taken_at,
                  "first": parsed.first, "role": "unverified" if verdict is Verdict.BROKEN else "latest",
                  "anchor_at": None}
        self.store.write_journal_record(owner, record)
        self.unshipped += [f"{owner}/journal/{name}.age", f"{owner}/journal/{name}.json"]
        if verdict is Verdict.EXTENDS:
            self.store.remove(where, previous["file"])
        elif verdict is Verdict.REANCHOR:
            self.store.write_journal_record(owner, {**previous, "role": "pre_anchor", "anchor_at": taken_at})
            self.unshipped.append(f"{owner}/journal/{previous['file']}.json")
        elif verdict is Verdict.BROKEN:
            self.errors.append({"realm": owner, "seq": previous["last_seq"],
                                "message": broken_message(owner, previous)})
            return
        if owner != INSTANCE:
            self.store.set_head({"realm": owner, "realm_id": f["journal"], "seq": f["last_seq"],
                                 "hash": f["last_hash"], "at": taken_at})
            self.unshipped.append(f"{owner}/head.json")

    # ---- retention and shipping -------------------------------------------------
    def prune(self) -> list[str]:
        """Local retention: daily snapshots beyond DAILY_KEEP, superseded pre-upgrade
        snapshots after the grace period, and pre-anchor journal copies no kept
        snapshot predates. Nothing off-box is deleted. Returns what was removed."""
        removed: list[str] = []
        superseded = superseded_pins(self.store)
        now = self.now()
        times: list[str] = []
        for realm in self.store.realms():
            records = self.store.snapshot_records(realm)
            daily = [r for r in records if r["kind"] == "daily"]
            doomed = daily[:-DAILY_KEEP] + [
                r for r in records if r["kind"] == "pre-upgrade" and r["for_pin"] in superseded
                and now >= superseded[r["for_pin"]] + PRE_UPGRADE_GRACE]
            for r in doomed:
                self.store.remove(self.store.snapshots(realm), r["file"])
                removed.append(f"{realm}/snapshots/{r['file']}")
            kept = [r["taken_at"] for r in records if r not in doomed]
            times += kept
            removed += self._prune_journals(realm, kept)
        removed += self._prune_journals(INSTANCE, times)
        return removed

    def _prune_journals(self, owner: str, snapshot_times: list[str]) -> list[str]:
        out = []
        for r in prunable_pre_anchor(self.store.journal_records(owner), snapshot_times):
            self.store.remove(self.store.journals(owner), r["file"])
            out.append(f"{owner}/journal/{r['file']}")
        return out

    def ship(self, pending: list[str]) -> str | None:
        """Copy `pending` (store-relative names) off-box; None, or why it failed.
        What isn't copied stays in self.unshipped for the next run."""
        todo = list(dict.fromkeys(pending + self.unshipped))
        self.unshipped = []
        if not self.offbox.configured:
            return None
        for i, rel in enumerate(todo):
            owner_dir, _, name = rel.rpartition("/")
            where = RootDir(self.store.root.base, "backups", *owner_dir.split("/"))
            if not where.has(name):
                continue    # pruned since; nothing to copy
            try:
                fd = where.open_read(name)
                try:
                    self.offbox.upload(rel, fd)
                finally:
                    os.close(fd)
            except OffboxError as exc:
                self.unshipped = todo[i:]
                return f"The identity backups could not be copied off-box: {exc}"
        return None


def superseded_pins(store: Store) -> dict[str, datetime]:
    """Identity image pin -> when a later successful switch moved off it."""
    out: dict[str, datetime] = {}
    for switch in store.read_json(SWITCHES, {"switches": []})["switches"]:
        out.setdefault(switch["from"], parse_time(switch["at"]))
    return out


def record_switch(store: Store, from_pin: str, to_pin: str, at: datetime) -> None:
    """P3's image switch calls this once a switch has succeeded (pre-upgrade retention)."""
    data = store.read_json(SWITCHES, {"switches": []})
    data["switches"].append({"from": from_pin, "to": to_pin, "at": rfc3339(at)})
    store.write_json(SWITCHES, data)


def names_by_id(idp: AdminClient) -> dict[str, str]:
    return {r["realm_id"]: r["realm"] for r in idp.call("realm.list", {})["realms"]}


def pre_upgrade(backups: Backups, for_pin: str, progress: Callable[[str], None] = print) -> list[dict]:
    """Before an identity image switch (contract §9.4): `export.snapshot` of every
    realm, then `journal.export` at once, then the heads off-box. Any failure
    raises: the switch must not go ahead without every snapshot."""
    listed = backups.idp.call("realm.list", {})["realms"]
    blocked = [f"{r['realm']} ({r['state']})" for r in listed if r["state"] in NOT_READY]
    if blocked:
        raise CollectError(f"Realm {', '.join(blocked)} can't be snapshotted, so the identity image switch "
                           f"stops here; nothing was switched. See boxmunge health for the fix.")
    records = []
    for i, row in enumerate(listed, start=1):
        progress(f"Snapshotting realm {i} of {len(listed)}: {row['realm']}…")
        records.append(backups.snapshot(row["realm"], "pre-upgrade", for_pin))
    backups.export_journals({r["realm_id"]: r["realm"] for r in listed})
    problem = backups.ship([])
    if problem:
        raise OffboxError(problem + " The identity image switch stops here; nothing was switched.")
    return records
