# SPDX-License-Identifier: Apache-2.0
"""Where a snapshot sits in its realm's journal (`taken_seq`): recorded, listed, and
compared with --incident-cut before anything is stopped."""
from __future__ import annotations

import pytest

from boxmunge.identity.backup_store import check_record
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.restore_source import SourceRefused, listing
from boxmunge.identity.root_dir import RootDirError
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run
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


def test_a_snapshot_the_service_gave_no_place_is_recorded_so(ibox, monkeypatch):
    """An identity service from before contract 2.4 answers without `taken_seq`."""
    backups, call = ibox.backups(), ibox.fake.op_export_snapshot
    monkeypatch.setattr(ibox.fake, "op_export_snapshot",
                        lambda args: {k: v for k, v in call(args).items() if k != "taken_seq"})
    record = backups.snapshot("shop", "daily")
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


# ---- --incident-cut ---------------------------------------------------------------

def _two_snapshots(ibox) -> tuple[dict, dict]:
    tick(ibox.backups())
    ibox.later(hours=25)
    tick(ibox.backups())
    early, late = ibox.store.snapshot_records("shop")
    assert early["taken_seq"] < late["taken_seq"]
    return early, late


def _refused(ibox, *argv) -> str:
    run = Run(ibox)
    with pytest.raises(SourceRefused) as refused:
        run("shop", *argv, "--yes")
    assert run.runtime.calls == [] and "restore.finalise" not in [op for op, _ in ibox.fake.calls]
    return str(refused.value)


def test_a_snapshot_taken_after_the_cut_is_refused_naming_one_that_fits(ibox):
    early, late = _two_snapshots(ibox)
    cut = str(late["taken_seq"] - 1)
    text = _refused(ibox, late["file"], "--incident-cut", cut)
    assert f"was taken at journal entry {late['taken_seq']}, after the cut" in text
    assert f"sudo boxmunge-server identity restore shop {early['file']} --incident-cut {cut}" in text


def test_a_snapshot_taken_at_the_cut_is_used(ibox):
    _, late = _two_snapshots(ibox)
    run = Run(ibox)
    assert run("shop", late["file"], "--incident-cut", str(late["taken_seq"]), "--yes") == 0


def test_with_no_snapshot_before_the_cut_the_lowest_possible_cut_is_named(ibox):
    early, late = _two_snapshots(ibox)
    text = _refused(ibox, late["file"], "--incident-cut", "1")
    assert f"The lowest cut any of them allows is {early['taken_seq']}" in text


@pytest.mark.parametrize("known, why", [(True, "its place in the journal isn't known"),
                                        (False, "made before snapshots recorded their place")])
def test_a_snapshot_with_no_known_place_is_refused_with_a_cut_only(ibox, known, why):
    _, late = _two_snapshots(ibox)
    record = {**late, "taken_seq": None}
    if not known:
        del record["taken_seq"]
    ibox.store.write_snapshot_record(record)
    text = _refused(ibox, late["file"], "--incident-cut", "999")
    assert why in text and "can't be shown to be from before the cut" in text
    assert Run(ibox)("shop", late["file"], "--yes") == 0


def test_pre_upgrade_with_a_cut_picks_the_newest_that_fits(ibox):
    pins = []
    for letter in "ab":
        pins += pre_upgrade(ibox.backups(), "sha256:" + letter * 64, progress=lambda _t: None)
        ibox.later(minutes=5)
    first, second = pins
    run = Run(ibox)
    assert run("shop", "--pre-upgrade", "--incident-cut", str(first["taken_seq"]), "--yes") == 0
    assert f"Restoring realm shop from {first['file']}" in run.text()
    assert f"Passed over {second['file']}" in run.text() and "after the cut" in run.text()


def test_pre_upgrade_with_no_snapshot_before_the_cut_is_refused(ibox):
    pre_upgrade(ibox.backups(), "sha256:" + "a" * 64, progress=lambda _t: None)
    text = _refused(ibox, "--pre-upgrade", "--incident-cut", "1")
    assert "No pre-upgrade snapshot of realm shop can be restored with --incident-cut 1" in text
