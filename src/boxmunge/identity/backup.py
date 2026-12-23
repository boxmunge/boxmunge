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
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from boxmunge.identity import host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE, REALM_ID, Store
from boxmunge.identity.manifest import realm_name_problem
from boxmunge.identity.journal_copies import (
    JournalCopyError, Verdict, broken_message, judge, parse, prunable_pre_anchor)
from boxmunge.identity.offbox import Offbox, OffboxError
from boxmunge.identity.offbox_seal import Sealer
from boxmunge.identity.offbox_ship import Shipping
from boxmunge.identity.root_dir import RootDir, RootDirError

DAILY_KEEP = 7
PRE_UPGRADE_GRACE = timedelta(days=14)
JOURNAL_LIMIT = 256 * 1024 * 1024
STATE = "state.json"
LONE_PAYLOAD_GRACE = timedelta(days=1)
SWITCHES = "image-switches.json"
NOT_READY = ("store_too_new", "store_not_migrated", "journal_too_new")
# Not-ready states that stop an image switch (store_not_migrated reuses its last snapshot).
BLOCKERS = ("store_too_new", "journal_too_new")
LOCK_WAIT = 15 * 60         # a shipping tick that is copying off-box finishes well inside this
STOPS = "The identity image switch stops here; nothing was switched."


def empty_state() -> dict:
    return {"schema_version": 1, "realms": {}, "last_export_at": None, "unshipped": [], "errors": [],
            "failures": [], "sync_error": None, "sync_warnings": [], "offbox": False, "offbox_latest": {},
            "offbox_head": {}, "offbox_extra": {}, "uploaded": [], "unnamed": None}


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


class UnnamedJournals(CollectError):
    """journal.export held realm journals that can't be named; every other one was stored
    (`exported`, as export_journals returns it). `conflicts` maps each id the sources
    disagree on to {name: [the sources that gave it]}; the other ids no source names."""

    def __init__(self, paths, realm_ids: list[str], exported: dict[str, dict],
                 conflicts: dict[str, dict[str, list[str]]] | None = None):
        self.realm_ids, self.exported, self.conflicts = realm_ids, exported, dict(conflicts or {})
        disputed = [rid for rid in realm_ids if rid in self.conflicts]
        gaps = [rid for rid in realm_ids if rid not in self.conflicts]
        parts = []
        if disputed:
            claims = "; ".join(f"{rid} is named " + ", ".join(
                f"{name} by {' and '.join(sources)}" for name, sources in sorted(self.conflicts[rid].items()))
                for rid in disputed)
            parts.append(f"The identity service exported the journal of realm {', '.join(disputed)}, a realm it no "
                         f"longer lists, and this box's sources disagree on its name ({claims}). A name one live "
                         f"realm holds, or two names for one realm, or one name for two realms, is never used: "
                         f"two realms' journals in one directory would break each other's copies. Find which "
                         f"record is wrong (realms.json is rebuilt by identity reconcile; a stray directory under "
                         f"identity/backups is not one boxmunge writes).")
        if gaps:
            parts.append(f"The identity service exported the journal of realm {', '.join(gaps)}, a realm it no "
                         f"longer lists and that neither this box's records (realms.json, the identity backups) "
                         f"nor the identity service's own instance journal name. Its instance journal names "
                         f"every realm it created, so a gap there means that journal was replaced or damaged: "
                         f"check boxmunge health's identity row for a journal error.")
        where = ", ".join(str(host_paths.journal_dir(paths) / f"{rid}.jsonl") for rid in realm_ids)
        super().__init__(" ".join(parts) + f" Every other journal was stored and copied; this one is not copied "
                         f"off the box, and it repeats at every run. The identity service still keeps it at "
                         f"{where}, and nothing in it is lost while the box is. Fix: copy that file off the box "
                         f"now (as root), so a lost box doesn't lose it.")


BROKEN_COPY = "broken_copy"      # an error's kind: the journal doesn't extend the last copy kept


@dataclass
class Backups(Shipping):
    paths: object
    idp: AdminClient
    store: Store
    offbox: Offbox
    sealer: Sealer
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)
    errors: list[dict] = field(default_factory=list)       # retention-rule failures this run
    warnings: list[str] = field(default_factory=list)      # off-box deletes that failed this run
    unshipped: list[str] = field(default_factory=list)     # off-box steps not done yet (see ship)
    offbox_latest: dict = field(default_factory=dict)      # owner -> {last_seq, last_hash, sha256, bytes} last written
    offbox_head: dict = field(default_factory=dict)        # realm -> {seq, hash} this box last wrote
    offbox_extra: dict = field(default_factory=dict)       # owner/journal or realm/head -> extra copies kept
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
        emptied. Returns each journal owner's exported {seq, hash}, verified or not.
        `names_by_id` is the identity service's realm_id -> realm (realm.list or health).
        A retired realm keeps its journal and the service keeps exporting it (contract
        §6.9), but neither lists it: its name comes from the box's records and the
        instance journal (known_names). Every journal that can be named is stored; one
        that can't raises UnnamedJournals afterwards, with what was stored. A realm whose
        journal the service couldn't copy or flush (contract 2.3 reports each) is added to
        `errors` (seq None: about no one copy); one it couldn't copy is not in the result."""
        result = self.idp.call("journal.export", {})
        exported: dict[str, dict] = {}
        try:
            names, conflicts = dict(names_by_id), {}
            if any(f["journal"] != "instance" and f["journal"] not in names for f in result["files"]):
                names, conflicts = self.known_names(result["files"], names)
            unnamed = []
            # The instance journal first: it holds every tombstone, whatever else can't be stored.
            for f in sorted(result["files"], key=lambda f: f["journal"] != "instance"):
                owner = INSTANCE if f["journal"] == "instance" else names.get(f["journal"])
                if owner is None:
                    unnamed.append(f["journal"])
                    continue
                self._collect_journal(owner, f)
                exported[owner] = {"seq": f["last_seq"], "hash": f["last_hash"]}
                if f.get("flush") == "failed":      # not_ready is the realm's state, which health reports
                    self.errors.append({"realm": owner, "seq": None, "message": (
                        f"Realm {owner}: the identity service couldn't write its waiting journal entries, so its "
                        f"journal copy may lack them: {f.get('flush_message', 'no reason given')} "
                        f"Fix: check free disk space, then docker logs boxmunge-idp-admin.")})
            for row in result.get("not_copied", []):
                owner = names.get(row["journal"], row["journal"])
                self.errors.append({"realm": owner, "seq": None, "message": (
                    f"Realm {owner}: its journal couldn't be copied, so its newest entries are not off the box: "
                    f"{row['message']} Fix: {row['fix']}")})
        finally:
            for f in result["files"]:
                self.export.remove_name(f["file"], missing_ok=True)
        if unnamed:
            raise UnnamedJournals(self.paths, unnamed, exported,
                                  {rid: conflicts[rid] for rid in unnamed if rid in conflicts})
        return exported

    def known_names(self, files: list[dict], listed: dict[str, str]) -> tuple[dict[str, str], dict]:
        """(realm_id -> realm, the conflicts) from every source: `listed` (the identity
        service's own list), realms.json (which keeps a retired realm's entry), the journal
        copies and snapshots already kept, and the instance journal in `files`
        (journal.export's), whose realm.created and realm.tombstoned lines name every realm
        the service ever had. A name that isn't a realm name, or an id that isn't a realm
        id, is dropped. A listed realm always keeps its listed name. Any other id that
        claims a listed realm's name, has two names, or shares its name with another id is
        left unnamed and returned in the conflicts (id -> {name: [sources]}): two realms'
        journals in one directory would break each other's copies."""
        from boxmunge.identity import realms
        try:
            data = realms.load(self.paths) or realms.empty()
        except realms.RealmsFileError as exc:
            raise CollectError(f"A retired realm's journal can't be named: {exc}") from exc
        records: dict[str, set[str]] = {}
        for realm in self.store.realms():
            if realm_name_problem(realm) is not None:
                continue        # not a directory boxmunge writes; prune says so
            for rid in [r["journal"] for r in self.store.journal_records(realm)] + [
                    r["realm_id"] for r in self.store.snapshot_records(realm)]:
                records.setdefault(rid, set()).add(realm)
        sources = {"the identity service's realm list": {k: {v} for k, v in listed.items()},
                   "realms.json": {e["id"]: {realm} for realm, e in data["realms"].items()},
                   "the identity backups": records, "the instance journal": self._instance_names(files)}
        found: dict[str, dict[str, list[str]]] = {}
        for label, source in sources.items():
            for realm_id, given in source.items():
                for realm in given:
                    if REALM_ID.fullmatch(realm_id) and realm_name_problem(realm) is None:
                        found.setdefault(realm_id, {}).setdefault(realm, []).append(label)
        names = dict(listed)            # the service's own list is the truth for its realms
        live = set(names.values())
        others = {rid: given for rid, given in found.items() if rid not in names}
        holders: dict[str, set[str]] = {}
        for rid, given in others.items():
            for realm in given:
                holders.setdefault(realm, set()).add(rid)
        conflicts = {}
        for rid, given in others.items():
            if len(given) > 1 or live & set(given) or len(holders[next(iter(given))]) > 1:
                conflicts[rid] = given
            else:
                names[rid] = next(iter(given))
        return names, conflicts

    def _instance_names(self, files: list[dict]) -> dict[str, set[str]]:
        """realm_id -> every slug the exported instance journal's realm.created and
        realm.tombstoned lines give it, unchecked (known_names checks every name it uses)."""
        names: dict[str, set[str]] = {}
        for f in files:
            if f["journal"] != "instance":
                continue
            fd = self._checked_fd(f["file"], f["sha256"], f["bytes"])
            try:
                data = _read_all(fd, f["file"])
            finally:
                os.close(fd)
            parse(data, f["file"])          # a chained journal, or JournalCopyError
            for raw in data.splitlines():
                line = json.loads(raw)
                subject = line.get("subject")
                if line.get("event") in ("realm.created", "realm.tombstoned") and isinstance(subject, dict) \
                        and isinstance(subject.get("realm_id"), str) and isinstance(subject.get("slug"), str):
                    names.setdefault(subject["realm_id"], set()).add(subject["slug"])
        return names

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
                # Evidence: the first copy that broke the rule and the newest; none in between,
                # here or off-box.
                for r in [r for r in self.store.journal_records(owner) if r["role"] == "unverified"][1:]:
                    self.store.remove(where, r["file"])
                    self._delete_offbox(f"{owner}/journal/{r['file']}")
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
            self.errors.append({"realm": owner, "seq": previous["last_seq"], "kind": BROKEN_COPY,
                                "message": broken_message(owner, previous)})
            return
        self.unshipped.append(f"latest {owner} {name}")
        if owner != INSTANCE:
            self.store.set_head({"realm": owner, "realm_id": f["journal"], "seq": f["last_seq"],
                                 "hash": f["last_hash"], "at": taken_at})
            self.unshipped.append(f"head {owner}")

    # ---- retention and shipping -------------------------------------------------
    def prune(self) -> list[str]:
        """Local retention: daily snapshots beyond DAILY_KEEP, superseded pre-upgrade
        snapshots after the grace period (never a realm's newest of a store schema), and
        pre-anchor journal copies no kept snapshot predates. The same copies go off-box at the next ship, so the
        off-box store is bounded like the local one. Returns what was removed."""
        removed: list[str] = []
        superseded = superseded_pins(self.store)
        switches = read_switches(self.store)
        now = self.now()
        times: list[str] = []
        for realm in self.store.realms():
            records = self.store.snapshot_records(realm)
            daily = [r for r in records if r["kind"] == "daily"]
            # The newest pre-upgrade snapshot of each store schema is always kept: it is what
            # `identity restore --pre-upgrade` picks for an identity service that reads that schema.
            newest = {r["store_schema"]: r["file"] for r in records if r["kind"] == "pre-upgrade"}
            doomed = daily[:-DAILY_KEEP] + [
                r for r in records if r["kind"] == "pre-upgrade" and r["file"] not in newest.values()
                and all(pin in superseded and now >= superseded[pin] + PRE_UPGRADE_GRACE
                        for pin in pins_covered(switches, r))]
            for r in doomed:
                self.store.remove(self.store.snapshots(realm), r["file"])
                removed.append(f"{realm}/snapshots/{r['file']}")
                self._delete_offbox(f"{realm}/snapshots/{r['file']}")
            kept = [r["taken_at"] for r in records if r not in doomed]
            times += kept
            removed += self._prune_journals(realm, kept)
        removed += self._prune_journals(INSTANCE, times)
        return removed + self._prune_lone_payloads()

    def _prune_lone_payloads(self) -> list[str]:
        """A payload whose record never got written (a crash between the two), once a day old."""
        out = []
        cutoff = self.now().timestamp() - LONE_PAYLOAD_GRACE.total_seconds()
        places = [(f"{r}/snapshots", self.store.snapshots(r)) for r in self.store.realms()]
        places += [(f"{o}/journal", self.store.journals(o)) for o in self.store.realms() + [INSTANCE]]
        for rel_dir, where in places:
            for stem, mtime in self.store.lone_payloads(where):
                if mtime <= cutoff:
                    where.remove_name(stem + ".age")
                    out.append(f"{rel_dir}/{stem}.age (no record)")
                    self._delete_offbox(f"{rel_dir}/{stem}")
        return out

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

    # ---- state ------------------------------------------------------------------
    def load(self, state: dict) -> None:
        """This box's off-box bookkeeping from state.json (see offbox_ship)."""
        self.unshipped, self.uploaded = list(state["unshipped"]), set(state["uploaded"])
        self.offbox_latest, self.offbox_head = dict(state["offbox_latest"]), dict(state["offbox_head"])
        self.offbox_extra = {k: list(v) for k, v in state["offbox_extra"].items()}

    def dump(self, state: dict) -> None:
        state.update(unshipped=self.unshipped, uploaded=sorted(self.uploaded), offbox_latest=self.offbox_latest,
                     offbox_head=self.offbox_head, offbox_extra=self.offbox_extra, offbox=self.offbox.configured)


def read_switches(store: Store) -> list[dict]:
    """The image switch records, oldest first. Raises RootDirError when one isn't in the shape record_switch writes."""
    rows = store.read_json(SWITCHES, {"switches": []})["switches"]
    if not isinstance(rows, list) or not all(
            isinstance(s, dict) and all(isinstance(s.get(k), str) for k in ("from", "to", "at"))
            and all(isinstance(s.get(k, {}), dict) for k in ("reused", "kept")) for s in rows):
        raise RootDirError(f"{store.root.path / SWITCHES} holds a switch record this release did not write. Correct "
                           f"it as root, or remove the file (the pre-upgrade snapshots are then all kept, and "
                           f"none can stand in for a realm until the next switch).")
    return rows


def superseded_pins(store: Store) -> dict[str, datetime]:
    """Identity image pin -> when the box last moved off it, for every pin it
    doesn't run now. Only a switch that finished moves the box off a pin, but a
    pending one may have (killed once the new image ran), so its new pin counts as
    live, as one a rollback went back to does, until the box moves off it again."""
    out: dict[str, datetime] = {}
    for switch in read_switches(store):
        state = switch.get("state", "done")
        if state == "done":
            out[switch["from"]] = parse_time(switch["at"])
        if state != "failed":
            out.pop(switch["to"], None)
    return out


def record_switch(store: Store, from_pin: str, to_pin: str, at: datetime,
                  reused: dict[str, str] | None = None, state: str = "done",
                  kept: dict[str, str] | None = None, release: str | None = None, schemas: dict | None = None) -> None:
    """P3's image switch records each switch as `pending` before it stops the old
    image and finishes it (finish_switch) once the new one runs or the old one is
    back. `reused` maps a realm to the earlier pre-upgrade snapshot file that stands
    in for it on this switch (pre_upgrade's store_not_migrated rule): kept while
    `to_pin` is. `kept` maps a realm to the snapshot from the switch this one undoes
    (switch_back): kept while `to_pin` is too, but the realm was served since, so
    unlike a reused one it never stands in for the realm on a later switch. `release`
    made the switch, and `schemas` are switch_back.read_schemas under `from_pin`."""
    switches = read_switches(store)
    switches.append({"from": from_pin, "to": to_pin, "at": rfc3339(at), "reused": dict(reused or {}),
                     "kept": dict(kept or {}), "state": state, "release": release, "schemas": schemas})
    store.write_json(SWITCHES, {"switches": switches})


def finish_switch(store: Store, state: str, at: datetime) -> None:
    """The latest switch is `done` (the new image runs) or `failed` (the old one runs again)."""
    switches = read_switches(store)
    if not switches or switches[-1].get("state") != "pending":
        raise CollectError("The identity image switch record has no pending switch to finish. Check "
                           "identity/backups/image-switches.json as root.")
    switches[-1].update(state=state, at=rfc3339(at))
    store.write_json(SWITCHES, {"switches": switches})


def pins_covered(switches: list[dict], record: dict) -> set[str]:
    """The pins a pre-upgrade snapshot is the restore point for: the one it was
    taken for, and each switch it was reused on or kept across."""
    return {record["for_pin"]} | {s["to"] for s in switches for key in ("reused", "kept")
                                  if s.get(key, {}).get(record["realm"]) == record["file"]}


def snapshot_before(store: Store, switch: dict, realm: str, realm_id: str) -> dict | None:
    """The newest pre-upgrade snapshot of `realm_id` taken for `switch` (no later one to its pin), or reused on it."""
    found = [r for r in store.snapshot_records(realm)
             if r["kind"] == "pre-upgrade" and r["realm_id"] == realm_id
             and (r["for_pin"] == switch["to"] and parse_time(r["taken_at"]) <= parse_time(switch["at"])
                  or switch.get("reused", {}).get(realm) == r["file"])]
    return found[-1] if found else None


def _stand_in(store: Store, realm: str, realm_id: str) -> tuple[dict | None, dict | None]:
    """(the latest switch record, its snapshot_before of the realm)."""
    switches = read_switches(store)
    if not switches:
        return None, None
    return switches[-1], snapshot_before(store, switches[-1], realm, realm_id)


def _reusable(backups: Backups, row: dict, head_ok: bool | None) -> dict:
    """The pre-upgrade snapshot that stands in for a `store_not_migrated` realm.

    Its start-up migration failed and every op on it is refused, so its store is
    unchanged since the snapshot taken before the switch that failed: the latest
    switch record's. Lines journaled between that snapshot and the stop (a
    sign-out, say) don't stop the reuse: they are exactly what restore.finalise
    replays. Raises CollectError when there is no such snapshot for this
    realm_id, or when health says the realm's journal head is not intact
    (`journal_head_ok` false)."""
    realm = row["realm"]
    _latest, record = _stand_in(backups.store, realm, row["realm_id"])
    if record is None:
        raise CollectError(f"Realm {realm} (store_not_migrated) has no pre-upgrade snapshot from the last identity "
                           f"image switch to stand in for it. {STOPS} "
                           f"Restore the realm first: sudo boxmunge-server identity restore {realm} "
                           f"<snapshot>, or roll the box back to the release it ran before.")
    if head_ok is not True:
        raise CollectError(f"Realm {realm} (store_not_migrated) reports journal_head_ok {head_ok!r}, not true: its "
                           f"journal can't be shown intact. {STOPS} "
                           f"Treat it as a security signal; see boxmunge health for the fix.")
    return record


def _check_extends(backups: Backups, record: dict) -> None:
    """The journal copy just exported for `record`'s realm holds the head the snapshot
    attests (seq and hash): the reused snapshot and the journal finalise will replay
    are one history. Raises CollectError otherwise."""
    realm, head = record["realm"], record["journal_head"]
    latest = [r for r in backups.store.journal_records(realm) if r["role"] == "latest"]
    problem = None
    if any(e["realm"] == realm and e.get("kind") == BROKEN_COPY for e in backups.errors):
        problem = "the journal it just exported does not extend the last copy kept (truncated or changed)"
    elif len(latest) != 1:
        problem = f"there are {len(latest)} latest journal copies, not one"
    else:
        fd = backups.store.open_plain(backups.store.journals(realm), latest[0]["file"])
        try:
            parsed = parse(_read_all(fd, latest[0]["file"]), latest[0]["file"])
        finally:
            os.close(fd)
        if head["seq"] != 0 and parsed.hashes.get(head["seq"]) != head["hash"]:
            problem = (f"its exported journal does not hold the snapshot's head (seq {head['seq']}, hash "
                       f"{head['hash'][:12]}…)")
    if problem:
        raise CollectError(f"Realm {realm} (store_not_migrated): {problem}, so its pre-upgrade snapshot of "
                           f"{record['taken_at']} can't stand in for it. {STOPS} "
                           f"See boxmunge health for the fix.")


def pre_upgrade_offline(backups: Backups, running_pin: str, realm_ids: dict[str, str],
                        progress: Callable[[str], None] = print) -> list[dict]:
    """The switch on to another release's image from one that doesn't come up healthy
    (a switch killed part-way, or a new image that never started; undoing the switch
    to it is switch_back's, which goes ahead regardless): nothing can be
    snapshotted through it, and nothing was served by it, so every realm reuses its
    snapshot from the switch to it, by the store_not_migrated rule. Only while that
    switch is `pending` or `failed`: an image whose switch finished has served, and
    its realms' snapshot would roll back everything since, so that is refused.
    `realm_ids` is realms.json's realm -> realm_id. Raises CollectError."""
    records = []
    for realm, realm_id in sorted(realm_ids.items()):
        latest, record = _stand_in(backups.store, realm, realm_id)
        if latest is not None and latest["to"] == running_pin and latest.get("state", "done") == "done":
            raise CollectError(f"The identity service ({running_pin[:19]}…) isn't healthy, and it served realm "
                               f"{realm} after its switch finished, so the snapshot from that switch would roll "
                               f"back everything since. Nothing was switched. Read docker logs boxmunge-idp-admin "
                               f"and fix the service, or restore the realm from its latest daily snapshot and "
                               f"journal: sudo boxmunge-server identity restore {realm} <snapshot>.")
        if latest is None or latest["to"] != running_pin or record is None:
            raise CollectError(f"The identity service ({running_pin[:19]}…) isn't healthy, so realm {realm} can't "
                               f"be snapshotted, and no snapshot from the switch to that image stands in for it. "
                               f"Nothing was switched. Read docker logs boxmunge-idp-admin, then restore the realm "
                               f"(sudo boxmunge-server identity restore {realm} <snapshot>) or fix the service.")
        progress(f"Realm {realm}: the identity service isn't healthy; reusing the pre-upgrade snapshot of "
                 f"{record['taken_at']}")
        records.append(record)
    return records


def pre_upgrade(backups: Backups, for_pin: str, progress: Callable[[str], None] = print) -> list[dict]:
    """Before an identity image switch (contract §9.4): `export.snapshot` of every
    realm, then `journal.export` at once, then the heads off-box. A
    `store_not_migrated` realm reuses its snapshot from the last switch
    (_reusable); `store_too_new` and `journal_too_new` stop it in either direction. Any
    failure raises: the switch must not go ahead without every realm covered (the one
    exception is switch_back). Snapshots without the journal copy that follows them are
    removed again before it raises, and what the run queued for the off-box store is
    kept in state.json for the next one."""
    listed = backups.idp.call("realm.list", {})["realms"]
    blocked = [f"{r['realm']} ({r['state']})" for r in listed if r["state"] in BLOCKERS]
    if blocked:
        raise CollectError(f"Realm {', '.join(blocked)} can't be snapshotted. {STOPS} See boxmunge health for the fix.")
    heads = {}
    if any(r["state"] == "store_not_migrated" for r in listed):
        heads = {r["realm_id"]: r["journal_head_ok"] for r in backups.idp.call("health", {})["realms"]}
    with backups.store.lock(LOCK_WAIT, "the pre-upgrade identity snapshots"):
        state = backups.store.read_json(STATE, empty_state())
        earlier = state["errors"]
        backups.load(state)

        def save(**fields) -> None:
            backups.dump(state)
            state.update(errors=earlier + backups.errors, **fields)
            backups.store.write_json(STATE, state)

        taken: list[dict] = []
        try:
            records = _snapshot_all(backups, listed, heads, for_pin, progress, taken)
        except Exception as exc:  # noqa: BLE001 -- raised again, once nothing half-done is left
            try:
                _discard(backups, taken)
                save()
            except Exception as again:  # noqa: BLE001
                raise CollectError(f"{exc} Clearing what the unfinished snapshots left failed too: {again}") from exc
            raise
        save()      # the off-box queue, before a copy that may be cut off
        problem = backups.ship()
        save(sync_error=problem, sync_warnings=backups.warnings)
        for i, row in enumerate(listed):
            if row["state"] == "store_not_migrated":
                _check_extends(backups, records[i])
    if problem:
        raise OffboxError(f"{problem} {STOPS}")
    return records


def _snapshot_all(backups: Backups, listed: list[dict], heads: dict[str, bool | None], for_pin: str,
                  progress: Callable[[str], None], taken: list[dict]) -> list[dict]:
    """pre_upgrade's record of each `listed` realm, in order, then every journal; the ones made here go in `taken`."""
    records = []
    for i, row in enumerate(listed, start=1):
        if row["state"] == "store_not_migrated":
            record = _reusable(backups, row, heads[row["realm_id"]])
            progress(f"Realm {row['realm']}: data unchanged since the pre-upgrade snapshot of "
                     f"{record['taken_at']}; reusing it")
        else:
            progress(f"Snapshotting realm {i} of {len(listed)}: {row['realm']}…")
            record = backups.snapshot(row["realm"], "pre-upgrade", for_pin)
            taken.append(record)
        records.append(record)
    exported = backups.export_journals({r["realm_id"]: r["realm"] for r in listed})
    missing = [r["realm"] for r in listed if r["realm"] not in exported]
    if missing:
        why = {realm: f"Realm {realm}'s journal was not in the export." for realm in missing}
        why.update({e["realm"]: e["message"] for e in backups.errors if e["realm"] in why})
        raise CollectError(f"{' '.join(why.values())} {STOPS}")
    return records


def _discard(backups: Backups, taken: list[dict]) -> None:
    """Remove `taken` (no journal copy as new follows them) and what the identity service
    left in the export directory: files named in an answer that was refused are collected
    by nobody. Only under the store's lock, which every user of that directory holds."""
    for record in taken:
        backups.store.remove(backups.store.snapshots(record["realm"]), record["file"])
    for name in backups.export.names():
        backups.export.remove_name(name, missing_ok=True)
