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
import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE, RECORD_LIMIT, Store
from boxmunge.identity.journal_copies import (
    JournalCopyError, Verdict, broken_message, judge, parse, prunable_pre_anchor)
from boxmunge.identity.offbox import Offbox, OffboxError
from boxmunge.identity.root_dir import RootDir

DAILY_KEEP = 7
PRE_UPGRADE_GRACE = timedelta(days=14)
JOURNAL_LIMIT = 256 * 1024 * 1024
STATE = "state.json"
LATEST = "latest.jsonl"     # the one off-box object per journal (see Backups._ship_latest)
SWITCHES = "image-switches.json"
NOT_READY = ("store_too_new", "journal_too_new")


def empty_state() -> dict:
    return {"schema_version": 1, "realms": {}, "last_export_at": None, "unshipped": [], "errors": [],
            "failures": [], "sync_error": None, "offbox": False, "offbox_latest": {},
            "uploaded": []}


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
    unshipped: list[str] = field(default_factory=list)     # off-box steps not done yet (see ship)
    offbox_latest: dict = field(default_factory=dict)      # owner -> {last_seq, last_hash} this box last wrote
    # The upload ledger: off-box names this box wrote. Only these are ever deleted off-box,
    # so a rebuilt box (empty ledger) never deletes what the previous box left there.
    uploaded: set[str] = field(default_factory=set)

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
        self.unshipped += [f"copy {realm}/snapshots/{name}.age", f"copy {realm}/snapshots/{name}.json"]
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
        if verdict is Verdict.EXTENDS:
            self.store.remove(where, previous["file"])
        elif verdict is Verdict.REANCHOR:
            # The old journal's last copy goes off-box under its own name before the new
            # journal replaces the off-box latest copy (rule 2).
            self.store.write_journal_record(owner, {**previous, "role": "pre_anchor", "anchor_at": taken_at})
            self.unshipped += [f"copy {owner}/journal/{previous['file']}.age",
                               f"copy {owner}/journal/{previous['file']}.json"]
        elif verdict is Verdict.BROKEN:
            # Kept beside the latest copy, off-box too: the tamper signal survives there.
            self.unshipped += [f"copy {owner}/journal/{name}.age", f"copy {owner}/journal/{name}.json"]
            self.errors.append({"realm": owner, "seq": previous["last_seq"],
                                "message": broken_message(owner, previous)})
            return
        self.unshipped.append(f"latest {owner} {name}")
        if owner != INSTANCE:
            self.store.set_head({"realm": owner, "realm_id": f["journal"], "seq": f["last_seq"],
                                 "hash": f["last_hash"], "at": taken_at})
            self.unshipped.append(f"copy {owner}/head.json")

    # ---- retention and shipping -------------------------------------------------
    def prune(self) -> list[str]:
        """Local retention: daily snapshots beyond DAILY_KEEP, superseded pre-upgrade
        snapshots after the grace period, and pre-anchor journal copies no kept
        snapshot predates. The same copies go off-box at the next ship, so the
        off-box store is bounded like the local one. Returns what was removed."""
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
                self._delete_offbox(f"{realm}/snapshots/{r['file']}")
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
            self._delete_offbox(f"{owner}/journal/{r['file']}")
        return out

    def _delete_offbox(self, stem: str) -> None:
        if self.offbox.configured:
            self.unshipped += [f"delete {stem}.age", f"delete {stem}.json"]

    def ship(self) -> str | None:
        """Do the queued off-box steps in order; None, or why one failed. Steps:
        `copy <rel>` (a uniquely named file), `delete <rel>` (one pruned here), and
        `latest <owner> <name>` (see _ship_latest). What isn't done stays queued."""
        todo = list(dict.fromkeys(self.unshipped))
        self.unshipped = []
        if not self.offbox.configured:
            return None
        for i, step in enumerate(todo):
            kind, _, arg = step.partition(" ")
            try:
                if kind == "copy":
                    self._ship_copy(arg, arg)
                elif kind == "delete":
                    if arg in self.uploaded:
                        self.offbox.delete(arg)
                        self.uploaded.discard(arg)
                elif kind == "latest":
                    self._ship_latest(*arg.split(" "))
                else:
                    raise ValueError(f"unknown off-box step {step!r}")
            except OffboxError as exc:
                self.unshipped = todo[i:]
                return f"The identity backups could not be copied off-box: {exc}"
        return None

    def _local(self, rel: str) -> tuple[RootDir, str]:
        owner_dir, _, name = rel.rpartition("/")
        return RootDir(self.store.root.base, "backups", *owner_dir.split("/")), name

    def _ship_copy(self, rel: str, dest: str) -> bool:
        where, name = self._local(rel)
        if not where.has(name):
            return False    # pruned or superseded since; nothing to copy
        fd = where.open_read(name)
        try:
            self.offbox.upload(dest, fd)
        finally:
            os.close(fd)
        self.uploaded.add(dest)
        return True

    def _ship_latest(self, owner: str, name: str) -> None:
        """One off-box object per journal, `<owner>/journal/latest.jsonl`, overwritten
        only by a copy that passed the extension check (here, against the copy that
        became the latest before it: extension is transitive, and a re-anchor's old
        copy was shipped under its own name first). The off-box record must still be
        the one this box last wrote; if it isn't, the new copy goes under its own
        name, nothing is overwritten, and the realm gets an error."""
        where, _ = self._local(f"{owner}/journal/{name}")
        records = {r["file"]: r for r in self.store.journal_records(owner)}
        if name not in records:
            return          # superseded locally by a newer latest copy, which is queued too
        record = records[name]
        found = self._offbox_record(f"{owner}/journal/{LATEST}.json")
        expected = self.offbox_latest.get(owner)
        if (found and {"last_seq": found["last_seq"], "last_hash": found["last_hash"]}) != (expected or None):
            self._ship_copy(f"{owner}/journal/{name}.age", f"{owner}/journal/{name}.age")
            self._ship_copy(f"{owner}/journal/{name}.json", f"{owner}/journal/{name}.json")
            self.errors.append({"realm": owner, "seq": record["last_seq"], "message": (
                f"The off-box latest journal copy of {owner} isn't the one this box last wrote, so it was "
                f"kept and the new copy was stored off-box as {name}. Find out what changed it.")})
            return
        self._ship_copy(f"{owner}/journal/{name}.age", f"{owner}/journal/{LATEST}.age")
        self._upload_bytes(f"{owner}/journal/{LATEST}.json",
                           (json.dumps({**record, "file": LATEST}, indent=2, sort_keys=True) + "\n").encode())
        self.offbox_latest[owner] = {"last_seq": record["last_seq"], "last_hash": record["last_hash"]}

    def _offbox_record(self, rel: str) -> dict | None:
        folder, _, name = rel.rpartition("/")
        if name not in self.offbox.names(folder):
            return None
        with tempfile.TemporaryFile() as f:
            self.offbox.download(rel, f.fileno())
            f.seek(0)
            data = f.read(RECORD_LIMIT + 1)
        try:
            record = json.loads(data.decode("utf-8"))
            return {"last_seq": int(record["last_seq"]), "last_hash": str(record["last_hash"])}
        except (UnicodeDecodeError, ValueError, KeyError, TypeError):
            return {"last_seq": -1, "last_hash": "unreadable"}

    def _upload_bytes(self, rel: str, data: bytes) -> None:
        with tempfile.TemporaryFile() as f:
            f.write(data)
            f.flush()
            self.offbox.upload(rel, f.fileno())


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
    state = backups.store.read_json(STATE, empty_state())
    backups.unshipped, backups.offbox_latest = list(state["unshipped"]), dict(state["offbox_latest"])
    backups.uploaded = set(state["uploaded"])
    records = []
    for i, row in enumerate(listed, start=1):
        progress(f"Snapshotting realm {i} of {len(listed)}: {row['realm']}…")
        records.append(backups.snapshot(row["realm"], "pre-upgrade", for_pin))
    backups.export_journals({r["realm_id"]: r["realm"] for r in listed})
    problem = backups.ship()
    state.update(unshipped=backups.unshipped, offbox_latest=backups.offbox_latest, sync_error=problem,
                 uploaded=sorted(backups.uploaded),
                 errors=state["errors"] + backups.errors)
    backups.store.write_json(STATE, state)
    if problem:
        raise OffboxError(problem + " The identity image switch stops here; nothing was switched.")
    return records
