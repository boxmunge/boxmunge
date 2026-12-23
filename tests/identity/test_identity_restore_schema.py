# SPDX-License-Identifier: Apache-2.0
"""`identity restore --pre-upgrade` after a rollback: only a snapshot the running identity
service can read is picked (0.14.0-rc.1 rehearsal X1).

The rehearsal: A -> v3 migrated the realm to store schema 5; the switch back to A
snapshotted it first (a pre-upgrade snapshot holding schema 5), and A then showed the
realm store_too_new. The printed remedy, --pre-upgrade, took that newest snapshot and
the restore came back store_too_new again.
"""
from __future__ import annotations

import pytest

from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.restore_source import SourceRefused
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run
from tests.identity.test_reconcile import manifest

PIN_A, PIN_V3 = "sha256:" + "a" * 64, "sha256:" + "3" * 64


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


def _switch_snapshot(box, pin: str) -> dict:
    [record] = [r for r in pre_upgrade(box.backups(), pin, progress=lambda _t: None) if r["realm"] == "shop"]
    return record


@pytest.fixture
def rolled_back(ibox):
    """A daily (schema 4), the snapshot before A -> v3 (schema 4), v3 migrates the store,
    the snapshot before v3 -> A (schema 5), and A runs again (reads schema 4)."""
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    ibox.later(minutes=1)
    before_upgrade = _switch_snapshot(ibox, PIN_V3)
    ibox.fake.store_schema = 5
    ibox.later(minutes=5)
    before_rollback = _switch_snapshot(ibox, PIN_A)
    ibox.fake.store_schema = 4
    assert (before_upgrade["store_schema"], before_rollback["store_schema"]) == (4, 5)
    return ibox, before_upgrade, before_rollback


def test_pre_upgrade_passes_over_the_snapshot_the_rollback_switch_took(rolled_back):
    box, before_upgrade, before_rollback = rolled_back
    run = Run(box)
    assert run("shop", "--pre-upgrade", "--yes") == 0
    assert f"Restoring realm shop from {before_upgrade['file']}" in run.text()
    assert (f"Passed over {before_rollback['file']} (taken {before_rollback['taken_at']}): it holds store "
            f"schema 5, newer than this identity service reads (4).") in run.text()
    assert run.notices == [f"Realm shop was restored from snapshot {before_upgrade['file']} by the owner."]


def test_a_named_snapshot_too_new_to_read_is_refused_naming_the_one_to_use(rolled_back):
    box, before_upgrade, before_rollback = rolled_back
    run = Run(box)
    with pytest.raises(SourceRefused) as refused:
        run("shop", before_rollback["file"], "--yes")
    text = str(refused.value)
    assert "holds store schema 5, newer than this identity service reads (4)" in text
    assert f"sudo boxmunge-server identity restore shop {before_upgrade['file']}" in text
    assert run.runtime.calls == []                     # refused before anything stopped


def test_with_no_readable_pre_upgrade_snapshot_the_refusal_names_the_newest_readable_one(ibox):
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    daily = ibox.store.snapshot_records("shop")[-1]
    ibox.fake.store_schema = 5
    ibox.later(minutes=5)
    _switch_snapshot(ibox, PIN_A)
    ibox.fake.store_schema = 4
    run = Run(ibox)
    with pytest.raises(SourceRefused, match="Every pre-upgrade snapshot of realm shop holds data newer") as refused:
        run("shop", "--pre-upgrade", "--yes")
    assert f"restore shop {daily['file']}" in str(refused.value) and run.runtime.calls == []


def test_the_listing_shows_each_snapshots_store_schema(rolled_back):
    box, _, before_rollback = rolled_back
    run = Run(box)
    with pytest.raises(Exception, match="Name the snapshot"):
        run("shop")
    assert f"  {before_rollback['file']}  (pre-upgrade, taken {before_rollback['taken_at']}" in run.text()
    assert "store schema 5)" in run.text() and "store schema 4)" in run.text()
