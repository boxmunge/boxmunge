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

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from boxmunge.identity import export_snapshot, host_paths
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_retention import Retention
from boxmunge.identity.backup_state import CollectError, hash_fd
from boxmunge.identity.backup_store import Store
from boxmunge.identity.journal_collect import JournalCollecting
from boxmunge.identity.offbox import Offbox
from boxmunge.identity.offbox_seal import Sealer
from boxmunge.identity.offbox_ship import Shipping
from boxmunge.identity.root_dir import RootDir


@dataclass
class Backups(JournalCollecting, Retention, Shipping):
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
    offbox_head: dict = field(default_factory=dict)        # owner -> {seq, hash} this box last wrote
    offbox_extra: dict = field(default_factory=dict)       # owner/journal or realm/head -> extra copies kept
    # The upload ledger: off-box names this box wrote. Only these are ever deleted off-box,
    # so a rebuilt box (empty ledger) never deletes what the previous box left there.
    uploaded: set[str] = field(default_factory=set)

    @property
    def export(self) -> RootDir:
        return RootDir(host_paths.export_dir(self.paths), private=False)

    def _checked_fd(self, file: str, sha256: str, size: int) -> int:
        fd = self.export.open_read(file)
        got = hash_fd(fd)
        if got != (sha256, size):
            os.close(fd)
            raise CollectError(f"The identity service's export {file} is {got[1]} bytes with sha256 {got[0]}, "
                               f"not the {size} bytes and {sha256} it reported. Nothing was stored. Check "
                               f"boxmunge health, then retry.")
        return fd

    # ---- snapshots ------------------------------------------------------------
    def snapshot(self, realm: str, kind: str, for_pin: str | None = None) -> dict:
        """export.snapshot of one realm, stored and encrypted; journal.export is the caller's next step."""
        result = export_snapshot.take(self.idp, realm)
        try:
            if result["journal_head"]["seq"] == 0:
                raise CollectError(f"The snapshot of realm {realm} can't be tied to its journal, so it was not kept. "
                                   f"The realm's data was put back and that restore isn't finished: finish it with: "
                                   f"sudo boxmunge-server identity restore {realm} <snapshot>.")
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
        if "taken_seq" in result:       # contract 2.4; without it the copy's place isn't known
            record["taken_seq"] = result["taken_seq"]
        self.store.write_snapshot_record(record)
        self.unshipped += [f"copy {realm}/snapshots/{name}.age", f"copy {realm}/snapshots/{name}.json"]
        return record

    # ---- state ------------------------------------------------------------------
    def load(self, state: dict) -> None:
        """This box's off-box bookkeeping from state.json (see offbox_ship)."""
        self.unshipped, self.uploaded = list(state["unshipped"]), set(state["uploaded"])
        self.offbox_latest, self.offbox_head = dict(state["offbox_latest"]), dict(state["offbox_head"])
        self.offbox_extra = {k: list(v) for k, v in state["offbox_extra"].items()}

    def dump(self, state: dict) -> None:
        state.update(unshipped=self.unshipped, uploaded=sorted(self.uploaded), offbox_latest=self.offbox_latest,
                     offbox_head=self.offbox_head, offbox_extra=self.offbox_extra, offbox=self.offbox.configured)
