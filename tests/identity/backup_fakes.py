# SPDX-License-Identifier: Apache-2.0
"""Fakes for identity backup and restore tests.

ExportingIdp extends the fake identity service with what backups need:
real export files (snapshots and hash-chained journal lines) in an export
directory, and the parts of finalise's replay the tests check (the latest
`realm.applied` configuration and `user.disabled`). FakeCipher, FakeOffbox
and FakeRuntime stand in for age, rclone and the containers.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path

from boxmunge.identity.journal_copies import Parsed, parse
from tests.identity.fake_idp import FakeIdp, Refuse, line_hash

ZERO = "0" * 64


class ExportingIdp(FakeIdp):
    def __init__(self, export_dir: Path, **kw):
        super().__init__(**kw)
        self.export_dir = export_dir
        self.applied: dict[tuple[str, int], dict] = {}    # (realm_id, seq) -> configuration
        self.bodies: dict[str, bytes] = {}                 # snapshot file -> its bytes
        self.tamper: dict[str, list] = {}                  # realm slug -> journal to export instead

    def journal(self, realm, event: str, subject: dict) -> dict:
        line = super().journal(realm, event, subject)
        if event == "realm.applied":
            self.applied[(realm.realm_id, line["seq"])] = self.applied_config(realm)
        return line

    def op_export_snapshot(self, args):
        result = super().op_export_snapshot(args)
        body = json.dumps({"snapshot": result["file"], "nonce": os.urandom(8).hex()}).encode()
        (self.export_dir / result["file"]).write_bytes(body)
        self.bodies[result["file"]] = body
        return {**result, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}

    def _render(self, lines: list[dict]) -> bytes:
        return b"".join(json.dumps(x, sort_keys=True, separators=(",", ":")).encode() + b"\n" for x in lines)

    def _instance_lines(self) -> list[dict]:
        out, prev = [], ZERO
        for i, entry in enumerate(self.instance_journal, start=1):
            line = {"jv": 1, "seq": i, "at": entry["at"], "origin": "admin", "realm_id": entry["realm_id"],
                    "event": entry["event"], "subject": {"realm_id": entry["realm_id"], "slug": entry["realm"]},
                    "actor": {"kind": "system"}, "details": {}, "prev": prev}
            line["hash"] = prev = line_hash(prev, line)
            out.append(line)
        return out

    def instance_head(self) -> dict:
        lines = self._instance_lines()
        return {"seq": lines[-1]["seq"], "hash": lines[-1]["hash"]} if lines else {"seq": 0, "hash": ZERO}

    def op_realm_tombstone(self, args):
        result = super().op_realm_tombstone(args)
        return result if self.contract_23 else {**result, "instance_journal_head": self.instance_head()}

    def _check_instance_head(self, head: dict | None) -> None:
        if head and head["seq"] and not any((x["seq"], x["hash"]) == (head["seq"], head["hash"])
                                            for x in self._instance_lines()):
            raise Refuse("conflict", "/args/expected_instance_head",
                         f"The instance journal doesn't hold entry {head['seq']} that the control plane last saw, so "
                         f"a realm tombstoned or created since may be missing from it.",
                         "Put back the newest off-box copy of instance.jsonl, which holds that entry, restart the "
                         "identity service, then run finalise again.")

    def op_journal_export(self, args):
        stamp = self.clock.strftime("%Y%m%dT%H%M%SZ")
        journals = [("instance", self._instance_lines())] + [
            (r.realm_id, self.tamper.get(r.slug, r.journal))
            for r in sorted([*self.realms.values(), *self.retired.values()], key=lambda r: r.slug)]
        files = []
        for name, lines in journals:
            body = self._render(lines)
            file = f"journal-{name}-{stamp}.jsonl"
            (self.export_dir / file).write_bytes(body)
            last = lines[-1] if lines else {"seq": 0, "hash": ZERO}
            files.append({"file": file, "journal": name, "last_seq": last["seq"], "last_hash": last["hash"],
                          "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)})
        return {"files": files}

    def op_restore_finalise(self, args):
        r = self.realm_or_refuse(args["realm"])
        if r.state == "awaiting_finalise":
            self._check_instance_head(args.get("expected_instance_head"))
            configs = [self.applied[(r.realm_id, e["seq"])] for e in r.journal
                       if e["event"] == "realm.applied" and (r.realm_id, e["seq"]) in self.applied]
            if configs:
                cfg = copy.deepcopy(configs[-1])
                r.clients, r.roles, r.brand, r.revision = cfg["clients"], cfg["roles"], cfg["brand"], cfg["revision"]
            disabled = {e["subject"].get("user_id") for e in r.journal if e["event"] == "user.disabled"}
            for user in r.users:
                if user["user_id"] in disabled:
                    user["state"] = "disabled"
        return super().op_restore_finalise(args)


class FakeCipher:
    MAGIC = b"AGEFAKE1"

    def encrypt(self, in_fd: int, out_fd: int) -> None:
        data = _read(in_fd)
        os.write(out_fd, self.MAGIC + bytes(b ^ 0x5A for b in data))

    def decrypt(self, in_fd: int, out_fd: int) -> None:
        data = _read(in_fd)
        assert data.startswith(self.MAGIC), "not a FakeCipher payload"
        os.write(out_fd, bytes(b ^ 0x5A for b in data[len(self.MAGIC):]))


def _read(fd: int) -> bytes:
    chunks = []
    while chunk := os.read(fd, 1 << 20):
        chunks.append(chunk)
    return b"".join(chunks)


class FakeOffbox:
    configured = True

    def __init__(self):
        self.files: dict[str, bytes] = {}
        self.fail = False

    def upload(self, rel: str, fd: int) -> None:
        from boxmunge.identity.offbox import OffboxError
        if self.fail:
            raise OffboxError("remote unreachable")
        os.lseek(fd, 0, os.SEEK_SET)
        self.files[rel] = _read(fd)

    def names(self, rel_dir: str) -> list[str]:
        prefix = rel_dir + "/"
        return sorted(k[len(prefix):] for k in self.files if k.startswith(prefix) and "/" not in k[len(prefix):])

    def download(self, rel: str, fd: int) -> None:
        os.write(fd, self.files[rel])

    def delete(self, rel: str) -> None:
        from boxmunge.identity.offbox import OffboxError
        if self.fail:
            raise OffboxError("remote unreachable")
        self.files.pop(rel, None)


class FakeRuntime:
    """The containers: placing a snapshot hands the matching in-memory realm copy back."""

    def __init__(self, fake: ExportingIdp, journals: set[str] | None = None):
        self.fake = fake
        self.calls: list[str] = []
        self.journals = journals if journals is not None else {"instance.jsonl"} | {
            f"{r.realm_id}.jsonl" for r in fake.realms.values()}
        self.placed: str | None = None
        self.placed_journals: dict[str, list[dict]] = {}

    def stop(self) -> None:
        self.calls.append("stop")

    def start(self) -> None:
        self.calls.append("start")
        if self.placed is None:
            return
        self.fake.place_snapshot(self.placed)
        snap = self.fake.snapshots[self.placed]
        lines = self.placed_journals.get(f"{snap.realm_id}.jsonl")
        if lines is not None:
            self.fake.realms[snap.slug].journal = lines
        lines = self.placed_journals.get("instance.jsonl")
        if lines is not None:
            self.fake.instance_journal = [{"event": x["event"], "realm": x["subject"]["slug"],
                                           "realm_id": x["realm_id"], "at": x["at"]} for x in lines]

    def revive(self) -> bool:
        return False

    def resume_unit(self) -> str | None:
        self.calls.append("resume_unit")
        return None

    def has_journal(self, name: str) -> bool:
        return name in self.journals

    def place_snapshot(self, realm_id: str, plain_fd: int, before_replace) -> None:
        self.calls.append("place_snapshot")
        before_replace()
        body = _read(plain_fd)
        self.placed = next(f for f, b in self.fake.bodies.items() if b == body)

    def read_journal(self, name: str) -> Parsed:
        if name == "instance.jsonl":
            lines = self.fake._instance_lines()
        else:
            lines = next(r.journal for r in self.fake.realms.values() if f"{r.realm_id}.jsonl" == name)
        return parse("".join(json.dumps(x) + "\n" for x in lines).encode(), name)

    def place_journal(self, name: str, plain_fd: int, *, replace: bool = False) -> None:
        assert replace == (name in self.journals), f"{name}: replace={replace}"
        self.calls.append(f"place_journal {name}")
        self.placed_journals[name] = [json.loads(x) for x in _read(plain_fd).splitlines()]
        self.journals.add(name)
