# SPDX-License-Identifier: Apache-2.0
"""Where a snapshot sits in its realm's journal (`taken_seq`): recorded, listed, and
compared with --incident-cut before anything is stopped."""
from __future__ import annotations

import pytest

from boxmunge.identity.backup_store import check_record
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.restore_source import listing
from boxmunge.identity.root_dir import RootDirError
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    return box


def record_of(ibox) -> dict:
    return ibox.store.snapshot_records("shop")[-1]


def test_a_snapshot_records_its_own_journal_entry(ibox):
    tick(ibox.backups())
    [entry] = [e for e in ibox.fake.realms["shop"].journal if e["event"] == "snapshot.taken"]
    assert record_of(ibox)["taken_seq"] == entry["seq"]
    assert f"lowest --incident-cut {entry['seq']}, store schema" in listing([record_of(ibox)])[0]


def test_a_copy_that_attests_nothing_is_recorded_with_no_place(ibox):
    ibox.fake.set_state("shop", "awaiting_finalise")
    record = ibox.backups().snapshot("shop", "daily")
    assert record["taken_seq"] is None and record_of(ibox)["taken_seq"] is None
    assert "no --incident-cut: its place in the journal isn't known" in listing([record])[0]


def test_a_record_without_the_key_is_still_read_and_written(ibox):
    tick(ibox.backups())
    old = {k: v for k, v in record_of(ibox).items() if k != "taken_seq"}
    ibox.store.write_snapshot_record(old)
    assert record_of(ibox) == old
    assert "no --incident-cut: made before snapshots recorded" in listing([old])[0]


@pytest.mark.parametrize("wrong", [-1, "3", True, 1.5])
def test_a_place_that_is_no_entry_number_is_refused(ibox, wrong):
    tick(ibox.backups())
    with pytest.raises(RootDirError, match="taken_seq"):
        check_record("snapshot", {**record_of(ibox), "taken_seq": wrong}, "the record")
