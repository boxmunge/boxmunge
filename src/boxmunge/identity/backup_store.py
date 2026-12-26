# SPDX-License-Identifier: Apache-2.0
"""The identity backup store: age-encrypted realm snapshots and journal copies.

Layout under `<root>/identity/backups/` (root 0700, host_paths.backups_dir):

    <realm>/snapshots/<realm_id>-<stamp>-<kind>.sqlite.age   with  ....sqlite.json
    <realm>/journal/journal-<realm_id>-<stamp>.jsonl.age      with  ....jsonl.json
    <realm>/head.json            the realm's latest exported (seq, hash)
    _instance/journal/...        the instance journal's copies
    _instance/head.json          the newest instance-journal (seq, hash) seen; moves back only
                                 past entries the owner accepted as lost (its `accepted`)
    state.json                   what the shipping timer last did (health reads it)
    image-switches.json          identity image switches (pre-upgrade retention)
    finalise-<realm>.json        the arguments of an unfinished restore (finalise_record)

Each `.age` file has a plaintext record beside it naming what it holds
(hashes, journal heads, times): never a secret. The off-box copy mirrors
this layout under `<backup_remote>/_identity/`.

A record may hold keys this release doesn't know: a later release wrote it, and the box
went back. Every key known here must be there and is checked; the others are ignored, and
kept when a record is rewritten in place. So a later release may add a key, but may not
change what a known one means.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol

from boxmunge.identity import host_paths
from boxmunge.identity.manifest import realm_name_problem
from boxmunge.identity.root_dir import RootDir, RootDirError

INSTANCE = "_instance"
SNAPSHOT_KINDS = ("daily", "pre-upgrade")
JOURNAL_ROLES = ("latest", "pre_anchor", "unverified")
RECORD_LIMIT = 256 * 1024
_SNAPSHOT_KEYS = {"file", "realm", "realm_id", "kind", "taken_at", "sha256", "bytes", "store_schema",
                  "journal_head", "for_pin"}
# The seq of the copy's own journal entry (contract 2.4). Absent when the identity service
# gave none: the copy's place in the journal isn't known.
_TAKEN_SEQ = "taken_seq"
_JOURNAL_KEYS = {"file", "journal", "realm", "last_seq", "last_hash", "sha256", "bytes", "taken_at", "first",
                 "role", "anchor_at"}
_HEAD_KEYS = {"realm", "realm_id", "seq", "hash", "at"}
_INSTANCE_HEAD_KEYS = {"realm", "seq", "hash", "at"}     # its realm is INSTANCE
# Entries the owner accepted as lost, on this box's own record only: [{seq, hash, settled}].
# `settled` is false until an export has followed the acceptance.
_ACCEPTED = "accepted"
_HASH = re.compile(r"[0-9a-f]{64}")
# Stored names: the contract's export names (schemas export.snapshot.result and
# journal.export.result) with boxmunge's content-hash and kind suffixes, or the
# off-box `latest.jsonl` a restore fetched.
_REALM_ID = r"rlm_[0-7][0-9a-hjkmnp-tv-z]{25}"
REALM_ID = re.compile(_REALM_ID)
SNAPSHOT_FILE = re.compile(rf"{_REALM_ID}-\d{{8}}T\d{{6}}Z-[0-9a-f]{{12}}-(daily|pre-upgrade)\.sqlite")
JOURNAL_FILE = re.compile(rf"(journal-(instance|{_REALM_ID})-\d{{8}}T\d{{6}}Z-[0-9a-f]{{12}}|latest)\.jsonl")
LOCK = ".lock"


class BackupsBusy(Exception):
    """Another run holds the identity backup lock: (message with the fix)."""


class Cipher(Protocol):
    def encrypt(self, in_fd: int, out_fd: int) -> None: ...
    def decrypt(self, in_fd: int, out_fd: int) -> None: ...


@dataclass
class AgeCipher:
    """age to the box's backup key, run in the system container on descriptors."""
    paths: object

    def encrypt(self, in_fd: int, out_fd: int) -> None:
        from boxmunge.backup import encrypt_stream
        encrypt_stream(in_fd, out_fd, self.paths)

    def decrypt(self, in_fd: int, out_fd: int) -> None:
        from boxmunge.backup import decrypt_file
        decrypt_file(in_fd, out_fd, self.paths)


def _refuse(where: str, what: str) -> RootDirError:
    return RootDirError(f"{where} is not a record this release wrote ({what}). Remove it, or put back the "
                        f"copy from the off-box store.")


def _owner_ok(value: object) -> bool:
    return isinstance(value, str) and (value == INSTANCE or not realm_name_problem(value))


def _is_place(entry: dict) -> bool:
    """A journal entry's seq and hash (seq 0: a journal with no entry)."""
    return (isinstance(entry["hash"], str) and bool(_HASH.fullmatch(entry["hash"]))
            and type(entry["seq"]) is int and entry["seq"] >= 0)


def _check(record: object, keys: set[str], where: str) -> dict:
    """The record's keys, every field later used as a name or path component, and a
    snapshot's store_schema and taken_seq (restore_source.pick_snapshot compares them)."""
    if not isinstance(record, dict) or not keys <= set(record):
        raise _refuse(where, f"it needs the keys {sorted(keys)}")
    if keys == _HEAD_KEYS:
        names = {"realm": _owner_ok(record["realm"]) and record["realm"] != INSTANCE,
                 "realm_id": isinstance(record["realm_id"], str) and bool(REALM_ID.fullmatch(record["realm_id"]))}
    elif keys == _INSTANCE_HEAD_KEYS:
        names = {"realm": record["realm"] == INSTANCE}
        accepted = record.get(_ACCEPTED, [])
        if not (_is_place(record) and isinstance(accepted, list) and all(
                isinstance(e, dict) and {"seq", "hash", "settled"} <= set(e) and _is_place(e)
                and type(e["settled"]) is bool for e in accepted)):
            raise _refuse(where, "its seq and hash are not a journal entry's")
    else:
        pattern = SNAPSHOT_FILE if keys == _SNAPSHOT_KEYS else JOURNAL_FILE
        names = {"file": isinstance(record["file"], str) and bool(pattern.fullmatch(record["file"])),
                 "realm": _owner_ok(record["realm"])}
        if keys == _SNAPSHOT_KEYS:
            names["realm_id"] = isinstance(record["realm_id"], str) and bool(REALM_ID.fullmatch(record["realm_id"]))
    wrong = sorted(k for k, ok in names.items() if not ok)
    if wrong:
        raise _refuse(where, f"its {', '.join(wrong)} is not a name boxmunge writes")
    if keys == _SNAPSHOT_KEYS and not (type(record["store_schema"]) is int and record["store_schema"] >= 0):
        # A restore compares it with the identity service's schema to pick a snapshot it can read.
        raise _refuse(where, "its store_schema is not a whole number")
    if keys == _SNAPSHOT_KEYS and _TAKEN_SEQ in record and not (
            type(record[_TAKEN_SEQ]) is int and record[_TAKEN_SEQ] >= 0):
        raise _refuse(where, "its taken_seq is not a whole number")
    return record


def check_record(kind: str, record: object, where: str) -> dict:
    """A record from elsewhere (the off-box store): `kind` is snapshot, journal,
    head or instance-head."""
    return _check(record, {"snapshot": _SNAPSHOT_KEYS, "journal": _JOURNAL_KEYS, "head": _HEAD_KEYS,
                           "instance-head": _INSTANCE_HEAD_KEYS}[kind], where)


class Store:
    def __init__(self, paths, cipher: Cipher):
        self.paths, self.cipher = paths, cipher
        self.root = RootDir(host_paths.identity_root(paths), "backups")

    # ---- places -------------------------------------------------------------
    def _owner(self, owner: str, *more: str) -> RootDir:
        """`owner`'s directory: a realm name or INSTANCE, checked before any path is built,
        so no caller can name a directory outside the store (`..`, `a/b`)."""
        if not _owner_ok(owner):
            raise RootDirError(f"{owner!r} is not a realm name, so nothing is stored under it in "
                               f"{self.root.path}. If such a directory is there, it is not one boxmunge writes: "
                               f"remove it as root.")
        return self.root.child(owner, *more)

    def snapshots(self, realm: str) -> RootDir:
        return self._owner(realm, "snapshots")

    def journals(self, owner: str) -> RootDir:
        """`owner` is a realm slug, or INSTANCE for the instance journal."""
        return self._owner(owner, "journal")

    def fetched(self, owner: str) -> RootDir:
        """A newer off-box journal copy a restore fetched beside the box's own (restore_source)."""
        return self._owner(owner, "fetched")

    # ---- encrypted payloads ---------------------------------------------------
    def put(self, where: RootDir, name: str, plain_fd: int) -> None:
        """Encrypt `plain_fd` (from its start) into `where/name.age`; never replaces."""
        os.lseek(plain_fd, 0, os.SEEK_SET)
        with where.new_file(name + ".age", replace=False) as out:
            self.cipher.encrypt(plain_fd, out)

    def open_plain(self, where: RootDir, name: str) -> int:
        """The decrypted `where/name.age` in an unnamed root-only temp, at offset 0.
        The caller closes it; nothing named holds the plaintext."""
        with self.root.fd(create=True) as dir_fd:
            tmp = f".plain-{os.urandom(6).hex()}.tmp"
            out = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                          dir_fd=dir_fd)
            os.unlink(tmp, dir_fd=dir_fd)
        try:
            src = where.open_read(name + ".age")
            try:
                self.cipher.decrypt(src, out)
            finally:
                os.close(src)
            os.lseek(out, 0, os.SEEK_SET)
            return out
        except BaseException:
            os.close(out)
            raise

    def lone_payloads(self, where: RootDir) -> list[tuple[str, float]]:
        """(name, mtime) of each `.age` payload whose record is missing (a crash between the two writes)."""
        names = set(where.names())
        out = []
        if not any(n.endswith(".age") for n in names):
            return out          # nothing there, or no such directory (a realm with journals only)
        with where.fd() as fd:
            for name in sorted(n for n in names if n.endswith(".age") and n.removesuffix(".age") + ".json" not in names):
                out.append((name.removesuffix(".age"), os.stat(name, dir_fd=fd, follow_symlinks=False).st_mtime))
        return out

    def remove(self, where: RootDir, name: str) -> None:
        """Remove a payload and its record (the payload first: a lone record is harmless)."""
        where.remove_name(name + ".age", missing_ok=True)
        where.remove_name(name + ".json", missing_ok=True)

    # ---- records ----------------------------------------------------------------
    def _write(self, where: RootDir, name: str, record: dict) -> None:
        where.write(name, (json.dumps(record, indent=2, sort_keys=True) + "\n").encode())

    def _read(self, where: RootDir, name: str) -> object:
        raw = where.read(name, RECORD_LIMIT)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RootDirError(f"{where.path / name} is not valid JSON. Remove it, or put back the copy from "
                               f"the off-box store.") from None

    def write_snapshot_record(self, record: dict) -> None:
        _check(record, _SNAPSHOT_KEYS, "snapshot record")
        self._write(self.snapshots(record["realm"]), record["file"] + ".json", record)

    def write_journal_record(self, owner: str, record: dict) -> None:
        _check(record, _JOURNAL_KEYS, "journal copy record")
        if record["role"] not in JOURNAL_ROLES:
            raise ValueError(f"journal copy role {record['role']!r}")
        self._write(self.journals(owner), record["file"] + ".json", record)

    def _records(self, where: RootDir, keys: set[str]) -> list[dict]:
        names = where.names()
        out = []
        for name in names:
            if name.endswith(".json") and name.removesuffix(".json") + ".age" in names:
                out.append(_check(self._read(where, name), keys, str(where.path / name)))
        return sorted(out, key=lambda r: (r["taken_at"], r["file"]))

    def snapshot_records(self, realm: str) -> list[dict]:
        """Every complete snapshot of `realm` (payload and record), oldest first."""
        return self._records(self.snapshots(realm), _SNAPSHOT_KEYS)

    def journal_records(self, owner: str) -> list[dict]:
        return self._records(self.journals(owner), _JOURNAL_KEYS)

    def fetched_records(self, owner: str) -> list[dict]:
        return self._records(self.fetched(owner), _JOURNAL_KEYS)

    def write_fetched_record(self, owner: str, record: dict) -> None:
        _check(record, _JOURNAL_KEYS, "fetched journal copy record")
        self._write(self.fetched(owner), record["file"] + ".json", record)

    def realms(self) -> list[str]:
        """The realms this store holds anything for."""
        try:
            with self.root.fd() as fd:
                return sorted(n for n in os.listdir(fd) if n != INSTANCE and not n.startswith(".")
                              and not n.endswith(".json"))
        except FileNotFoundError:
            return []

    # ---- heads, state and the switch record ------------------------------------
    def head(self, owner: str) -> dict | None:
        """`owner` is a realm slug, or INSTANCE for the instance journal's head."""
        where = self._owner(owner)
        if not where.has("head.json"):
            return None
        keys = _INSTANCE_HEAD_KEYS if owner == INSTANCE else _HEAD_KEYS
        return _check(self._read(where, "head.json"), keys, str(where.path / "head.json"))

    def set_head(self, head: dict) -> None:
        _check(head, _HEAD_KEYS, "journal head")
        self._write(self.root.child(head["realm"]), "head.json", head)

    def raise_instance_head(self, seq: int, digest: str, at: str) -> bool:
        """Keep this instance-journal head when it is newer than the kept one and not accepted
        as lost; whether it was. A kept head never moves back here: it is what shows that a
        later tombstone went missing (follow_instance_journal is the one way back)."""
        kept = self.head(INSTANCE)
        if seq <= (kept["seq"] if kept else 0) or self.loss_accepted(seq, digest):
            return False
        self._write_instance_head(seq, digest, at, self._accepted())
        return True

    def _write_instance_head(self, seq: int, digest: str, at: str, accepted: list[dict]) -> None:
        more = {k: v for k, v in (self.head(INSTANCE) or {}).items() if k not in _INSTANCE_HEAD_KEYS | {_ACCEPTED}}
        head = {**more, "realm": INSTANCE, "seq": seq, "hash": digest, "at": at, **({_ACCEPTED: accepted} if accepted else {})}
        self._write(self.root.child(INSTANCE), "head.json", _check(head, _INSTANCE_HEAD_KEYS, "instance journal head"))

    def _accepted(self) -> list[dict]:
        return (self.head(INSTANCE) or {}).get(_ACCEPTED, [])

    def loss_accepted(self, seq: int, digest: str) -> bool:
        """The owner accepted that the instance journal lacks this entry."""
        return any((e["seq"], e["hash"]) == (seq, digest) for e in self._accepted())

    def loss_unsettled(self) -> bool:
        """A loss was accepted since the last export, so the kept head has yet to follow the journal."""
        return any(not e["settled"] for e in self._accepted())

    def accept_instance_loss(self, lost: list[dict]) -> None:
        """The owner accepted that the instance journal lacks the entries `lost` ({seq, hash, at}).
        The end of the last journal copy is accepted with them: it is no newer. The next export
        follows the journal; whatever it still holds is taken off the list again."""
        copies = [{"seq": r["last_seq"], "hash": r["last_hash"]} for r in self.journal_records(INSTANCE)
                  if r["role"] == "latest" and r["last_seq"]]
        accepted = self._accepted()
        for e in lost + copies:
            if not any((e["seq"], e["hash"]) == (a["seq"], a["hash"]) for a in accepted):
                accepted.append({"seq": e["seq"], "hash": e["hash"], "settled": False})
        top = self.head(INSTANCE) or max(lost, key=lambda e: e["seq"])
        self._write_instance_head(top["seq"], top["hash"], top["at"], accepted)

    def follow_instance_journal(self, hashes: dict[int, str], seq: int, digest: str, at: str) -> bool:
        """Keep the head of the journal just exported (`hashes` is seq -> hash). False, with nothing
        changed, when the journal lacks the kept head and the owner hasn't accepted that."""
        def held(e: dict) -> bool:
            return e["seq"] == 0 or hashes.get(e["seq"]) == e["hash"]
        kept = self.head(INSTANCE)
        if kept is None and seq == 0:
            return True         # no entry yet: nothing to keep
        if kept is not None and not held(kept) and not self.loss_accepted(kept["seq"], kept["hash"]):
            return False
        accepted = [{**e, "settled": True} for e in self._accepted() if not held(e)]
        if kept is None or (kept["seq"], kept["hash"]) != (seq, digest) or kept.get(_ACCEPTED, []) != accepted:
            self._write_instance_head(seq, digest, at, accepted)
        return True

    def read_json(self, name: str, default: dict) -> dict:
        if not self.root.has(name):
            return default
        data = self._read(self.root, name)
        if not isinstance(data, dict) or not set(default) <= set(data):
            raise RootDirError(f"{self.root.path / name} is not a record this release wrote. Remove it; the "
                               f"next run writes it again.")
        return data

    def write_json(self, name: str, data: dict) -> None:
        self._write(self.root, name, data)

    @contextmanager
    def lock(self, wait: float, holder: str) -> Iterator[None]:
        """The one lock over state.json and the store: the shipping tick, the
        pre-upgrade snapshots, a restore and an off-box adopt each hold it
        throughout. Waits up to `wait` seconds, then raises BackupsBusy."""
        with self.root.fd(create=True) as dir_fd:
            fd = os.open(LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
        try:
            deadline = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise BackupsBusy(
                            f"Another identity backup step (a shipping tick, pre-upgrade snapshots, a restore or "
                            f"an off-box adopt) holds {self.root.path / LOCK}, so {holder} did not run. Wait for "
                            f"it to finish, then run {holder} again.") from None
                    time.sleep(0.5)
            yield
        finally:
            os.close(fd)
