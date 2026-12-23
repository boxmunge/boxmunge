# SPDX-License-Identifier: Apache-2.0
"""Collecting the journal copies journal.export writes (backup.Backups mixes this in)."""
from __future__ import annotations

import json
import os

from boxmunge.identity.backup_state import (
    BROKEN_COPY, LOST_INSTANCE, CollectError, UnnamedJournals, read_all, stamp_time)
from boxmunge.identity.backup_store import INSTANCE, REALM_ID
from boxmunge.identity.journal_copies import JournalCopyError, Verdict, broken_message, judge, parse
from boxmunge.identity.manifest import realm_name_problem


class JournalCollecting:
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
                broken = len(self.errors)
                self._collect_journal(owner, f)
                if owner == INSTANCE and len(self.errors) == broken:
                    self._keep_instance_head(f)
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
                data = read_all(fd, f["file"])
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

    def _keep_instance_head(self, f: dict) -> None:
        """Keep the exported instance journal's head when it holds the kept one, or the owner
        accepted that it doesn't; otherwise the kept head stays and the loss is an error."""
        fd = self._checked_fd(f["file"], f["sha256"], f["bytes"])
        try:
            hashes = parse(read_all(fd, f["file"]), f["file"]).hashes
        finally:
            os.close(fd)
        if not self.store.follow_instance_journal(hashes, f["last_seq"], f["last_hash"], stamp_time(f["file"])):
            self._lost_instance(self.store.head(INSTANCE)["seq"])
            return
        head = self.store.head(INSTANCE)        # a retire may have kept it already (retire_ship)
        if head is not None and self.offbox_head.get(INSTANCE) != {"seq": head["seq"], "hash": head["hash"]}:
            self.unshipped.append(f"head {INSTANCE}")

    def _lost_instance(self, seq: int) -> None:
        self.errors.append({"realm": INSTANCE, "seq": None, "kind": LOST_INSTANCE, "message": (
            f"The identity service's instance journal no longer holds entry {seq}, which this box saw earlier, so "
            f"the record that a realm was retired may be missing from it. Every copy kept so far stays. Fix: check "
            f"boxmunge identity realms for a retired realm that is back, and retire it again. If you know why the "
            f"entry is gone (this box was put back from an older image, say), accept the loss for any realm of this "
            f"box with: sudo boxmunge-server identity offbox-adopt <realm>")})

    def _collect_journal(self, owner: str, f: dict) -> None:
        # Export names have one-second stamps: the content hash keeps two copies in one
        # second apart, and an identical copy already kept is not stored twice.
        name = f["file"].removesuffix(".jsonl") + f"-{f['sha256'][:12]}.jsonl"
        if any(r["file"] == name for r in self.store.journal_records(owner)):
            return
        fd = self._checked_fd(f["file"], f["sha256"], f["bytes"])
        try:
            data = read_all(fd, f["file"])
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
            if verdict is Verdict.BROKEN and owner == INSTANCE \
                    and self.store.loss_accepted(previous["last_seq"], previous["last_hash"]):
                verdict = Verdict.REANCHOR      # the owner accepted it: the old copy is kept beside the new one
            if verdict is Verdict.BROKEN:
                # Evidence: the first copy that broke the rule and the newest; none in between,
                # here or off-box.
                for r in [r for r in self.store.journal_records(owner) if r["role"] == "unverified"][1:]:
                    self.store.remove(where, r["file"])
                    self._delete_offbox(f"{owner}/journal/{r['file']}")
            self.store.put(where, name, fd)
        finally:
            os.close(fd)
        taken_at = stamp_time(f["file"])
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
            if owner == INSTANCE:
                self._lost_instance(previous["last_seq"])
            else:
                self.errors.append({"realm": owner, "seq": previous["last_seq"], "kind": BROKEN_COPY,
                                    "message": broken_message(owner, previous)})
            return
        self.unshipped.append(f"latest {owner} {name}")
        if owner != INSTANCE:
            self.store.set_head({"realm": owner, "realm_id": f["journal"], "seq": f["last_seq"],
                                 "hash": f["last_hash"], "at": taken_at})
            self.unshipped.append(f"head {owner}")
