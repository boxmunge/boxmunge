# SPDX-License-Identifier: Apache-2.0
"""Local retention of the identity backups (backup.Backups mixes this in)."""
from __future__ import annotations

from datetime import timedelta

from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_copies import prunable_pre_anchor
from boxmunge.identity.switch_records import pins_covered, read_switches, superseded_pins

DAILY_KEEP = 7
PRE_UPGRADE_GRACE = timedelta(days=14)
LONE_PAYLOAD_GRACE = timedelta(days=1)


class Retention:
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
