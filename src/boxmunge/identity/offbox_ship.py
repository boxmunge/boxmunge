# SPDX-License-Identifier: Apache-2.0
"""Shipping the identity backups off-box (backup.Backups mixes this in).

Queued steps, done in this order each run: every `copy`, `latest` and
`head` step in the order queued, then every `delete`. A copy that fails
stops the copies (the rest stay queued, the run reports a sync error) and
the deletes wait for the next run, since a delete may drop an older copy a
pending one replaces; a delete that fails is a warning, stays queued and is retried next run, and
never holds a copy back. Deletes need delete rights on the remote: with an
append-only or object-lock credential they fail harmlessly.

    copy <rel>              a uniquely named file; a `.json` record goes signed
    latest <owner> <name>   the one `<owner>/journal/latest.jsonl` (see _ship_latest)
    head <owner>            the one `<owner>/head.json` (see _ship_head)
    delete <rel>            one pruned here, and only if this box uploaded it

`latest.jsonl` and `head.json` are overwritten only while the off-box object
is the one this box last wrote (offbox_latest, offbox_head in state.json),
checked through its signature, and for `latest.jsonl` the payload's hash
too. Anything else goes under its own name, nothing is overwritten and the
realm gets an error naming `identity offbox-adopt`. Of those extra copies
only the first and the newest are kept per journal or head.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile

from boxmunge.identity.backup_store import INSTANCE, RECORD_LIMIT
from boxmunge.identity.offbox import OffboxError
from boxmunge.identity.offbox_seal import ENVELOPE_LIMIT, SealRefused
from boxmunge.identity.root_dir import RootDir

LATEST = "latest.jsonl"


def adopt_fix(owner: str) -> str:
    realm = "<realm>" if owner == INSTANCE else owner
    return (f"If that off-box copy is one you expect (this box was rebuilt, or restored from an older image), "
            f"adopt it with: sudo boxmunge-server identity offbox-adopt {realm}")


def digest_fd(fd: int) -> dict:
    os.lseek(fd, 0, os.SEEK_SET)
    digest, size = hashlib.sha256(), 0
    while chunk := os.read(fd, 1 << 20):
        digest.update(chunk)
        size += len(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return {"sha256": digest.hexdigest(), "bytes": size}


def download_bytes(offbox, rel: str, limit: int) -> bytes:
    with tempfile.TemporaryFile() as f:
        offbox.download(rel, f.fileno())
        f.seek(0)
        data = f.read(limit + 1)
    if len(data) > limit:
        raise SealRefused(f"The off-box object {rel} is larger than {limit} bytes, so it isn't one this release "
                          f"wrote. Find out what changed it.")
    return data


def download_digest(offbox, rel: str) -> dict:
    with tempfile.TemporaryFile() as f:
        offbox.download(rel, f.fileno())
        f.flush()
        return digest_fd(f.fileno())


class Shipping:
    def ship(self) -> str | None:
        """Do the queued steps (module docstring); None, or why a copy failed.
        Delete failures land in self.warnings."""
        todo = list(dict.fromkeys(self.unshipped))
        self.unshipped = []
        if not self.offbox.configured:
            return None
        copies = [s for s in todo if not s.startswith("delete ")]
        deletes = [s for s in todo if s.startswith("delete ")]
        problem, pending = None, []
        for i, step in enumerate(copies):
            kind, _, arg = step.partition(" ")
            try:
                if kind == "copy":
                    self._ship_copy(arg, arg)
                elif kind == "latest":
                    self._ship_latest(*arg.split(" "))
                elif kind == "head":
                    self._ship_head(arg)
                else:
                    raise ValueError(f"unknown off-box step {step!r}")
            except (OffboxError, SealRefused) as exc:
                pending = copies[i:]
                problem = f"The identity backups could not be copied off-box: {exc}"
                break
        # Copies may queue deletes (extra copies beyond the first and newest): same run.
        deletes = list(dict.fromkeys(deletes + [s for s in self.unshipped if s.startswith("delete ")]))
        if problem is not None:
            # A delete may drop an older copy a pending one replaces: they wait for the copies.
            self.unshipped = pending + deletes
            return problem
        self.unshipped = []
        failed = []
        for step in deletes:
            rel = step.removeprefix("delete ")
            if rel not in self.uploaded:
                continue
            try:
                self.offbox.delete(rel)
                self.uploaded.discard(rel)
            except OffboxError as exc:
                failed.append(step)
                self.warnings.append(f"The pruned identity backup {rel} could not be deleted off-box ({exc}); "
                                     f"it is retried next run. Pruning needs delete rights on backup_remote: "
                                     f"with an append-only or object-lock credential the remote's lifecycle "
                                     f"rules bound the growth instead.")
        self.unshipped += failed
        return problem

    def _local(self, rel: str) -> tuple[RootDir, str]:
        owner_dir, _, name = rel.rpartition("/")
        return RootDir(self.store.root.base, "backups", *owner_dir.split("/")), name

    def _payload(self, where: RootDir, stem: str) -> dict | None:
        if not where.has(stem + ".age"):
            return None
        fd = where.open_read(stem + ".age")
        try:
            return digest_fd(fd)
        finally:
            os.close(fd)

    def _upload_sealed(self, dest: str, record: dict, payload: dict | None) -> None:
        with tempfile.TemporaryFile() as f:
            f.write(self.sealer.seal(dest, record, payload))
            f.flush()
            self.offbox.upload(dest, f.fileno())
        self.uploaded.add(dest)

    def _ship_copy(self, rel: str, dest: str) -> bool:
        """Copy one local file off-box; a `.json` record goes signed, with its payload's hash."""
        where, name = self._local(rel)
        if not where.has(name):
            return False    # pruned or superseded since; nothing to copy
        if name.endswith(".json"):
            payload = self._payload(where, name.removesuffix(".json"))
            if payload is None:
                return False
            record = json.loads(where.read(name, RECORD_LIMIT))
            self._upload_sealed(dest, {**record, "file": dest.rpartition("/")[2].removesuffix(".json")}, payload)
            return True
        fd = where.open_read(name)
        try:
            self.offbox.upload(dest, fd)
        finally:
            os.close(fd)
        self.uploaded.add(dest)
        return True

    def _offbox_opened(self, rel: str):
        """The signed off-box record at `rel`: None when there is none, else the Opened
        record, or the reason it can't be trusted (a string)."""
        folder, _, name = rel.rpartition("/")
        if name not in self.offbox.names(folder):
            return None
        try:
            opened = self.sealer.unseal(download_bytes(self.offbox, rel, ENVELOPE_LIMIT), rel)
        except SealRefused as exc:
            return str(exc)
        if not opened.trusted:
            return f"it is signed by key {opened.signer}, which this box doesn't trust"
        return opened

    def _extra(self, key: str, stem: str) -> None:
        """One more copy kept under its own name: keep the first and the newest only."""
        extras = self.offbox_extra.setdefault(key, [])
        if stem not in extras:
            extras.append(stem)
        for old in extras[1:-1]:
            self._delete_offbox(old)
        self.offbox_extra[key] = [extras[0], extras[-1]] if len(extras) > 1 else extras

    def _ship_latest(self, owner: str, name: str) -> None:
        """The one off-box `<owner>/journal/latest.jsonl`, overwritten only by a copy that
        passed the extension check (against the copy that became latest before it:
        extension is transitive, and a re-anchor's old copy went under its own name
        first), and only while the off-box record and payload are the ones this box
        last wrote. A retry after a half-done overwrite (payload written, record not;
        or both written, state not) is recognised as this box's own."""
        where, _ = self._local(f"{owner}/journal/{name}")
        records = {r["file"]: r for r in self.store.journal_records(owner)}
        if name not in records:
            return          # superseded locally by a newer latest copy, which is queued too
        record = records[name]
        new = {"last_seq": record["last_seq"], "last_hash": record["last_hash"], **self._payload(where, name)}
        expected = self.offbox_latest.get(owner)
        rel = f"{owner}/journal/{LATEST}"
        found = self._offbox_opened(rel + ".json")
        why = None
        if isinstance(found, str):
            why = found
        elif found is not None:
            seen = {"last_seq": found.record.get("last_seq"), "last_hash": found.record.get("last_hash"),
                    **(found.payload or {})}
            if seen not in (expected, new):
                why = "its record isn't the one this box last wrote"
            else:
                body = download_digest(self.offbox, rel + ".age") if LATEST + ".age" in self.offbox.names(
                    f"{owner}/journal") else None
                ok = {expected and (expected["sha256"], expected["bytes"]), (new["sha256"], new["bytes"])}
                if body is None or (body["sha256"], body["bytes"]) not in ok:
                    why = "its payload isn't the one its record names"
        elif expected is not None:
            why = "it is missing, though this box wrote one"
        if why is not None:
            self._ship_copy(f"{owner}/journal/{name}.age", f"{owner}/journal/{name}.age")
            self._ship_copy(f"{owner}/journal/{name}.json", f"{owner}/journal/{name}.json")
            self._extra(f"{owner}/journal", f"{owner}/journal/{name}")
            self.errors.append({"realm": owner, "seq": record["last_seq"], "message": (
                f"The off-box latest journal copy of {owner} isn't the one this box last wrote ({why}), so it "
                f"was kept and the new copy was stored off-box as {name}. Find out what changed it. "
                f"{adopt_fix(owner)}")})
            return
        self._ship_copy(f"{owner}/journal/{name}.age", f"{rel}.age")
        self._upload_sealed(f"{rel}.json", {**record, "file": LATEST}, {"sha256": new["sha256"], "bytes": new["bytes"]})
        self.offbox_latest[owner] = new

    def _ship_head(self, owner: str) -> None:
        """The one off-box `<owner>/head.json`: overwritten only while it is the head this
        box last wrote, and never with a lower seq (unless the local journal re-anchored
        from exactly that head, or the owner accepted that the instance journal lost it).
        What was accepted stays on this box. Otherwise the head goes under its own name, with an error."""
        head = self.store.head(owner)
        if head is None:
            return
        record = {k: v for k, v in head.items() if k != "accepted"}
        new = {"seq": head["seq"], "hash": head["hash"]}
        expected = self.offbox_head.get(owner)
        found = self._offbox_opened(f"{owner}/head.json")
        why = None
        if isinstance(found, str):
            why = found
        elif found is not None:
            seen = {"seq": found.record.get("seq"), "hash": found.record.get("hash")}
            if seen == new:
                pass
            elif seen != expected:
                why = "it isn't the head this box last wrote"
            elif new["seq"] < seen["seq"] and not self._reanchored_from(owner, seen) \
                    and not (owner == INSTANCE and self.store.loss_accepted(seen["seq"], seen["hash"])):
                why = f"it is at entry {seen['seq']}, and this box's head is lower ({new['seq']})"
        elif expected is not None:
            why = "it is missing, though this box wrote one"
        if why is None:
            self._upload_sealed(f"{owner}/head.json", record, None)
            self.offbox_head[owner] = new
            return
        stem = f"{owner}/head-{head['seq']}-{head['hash'][:12]}"
        self._upload_sealed(f"{stem}.json", record, None)
        self._extra(f"{owner}/head", stem)
        whose = "the instance journal" if owner == INSTANCE else f"realm {owner}"
        self.errors.append({"realm": owner, "seq": head["seq"], "message": (
            f"The off-box journal head of {whose} wasn't overwritten ({why}); this box's head (entry "
            f"{head['seq']}) was stored off-box as {stem.rpartition('/')[2]}.json. Find out what changed it. "
            f"{adopt_fix(owner)}")})

    def _reanchored_from(self, realm: str, seen: dict) -> bool:
        latest = [r for r in self.store.journal_records(realm) if r["role"] == "latest"]
        first = (latest[-1]["first"] or {}) if latest else {}
        return first.get("event") == "journal.started" and first.get("superseded_last_seq") == seen["seq"] \
            and first.get("superseded_last_hash") == seen["hash"]
