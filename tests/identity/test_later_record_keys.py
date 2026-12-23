# SPDX-License-Identifier: Apache-2.0
"""A later release may add keys to root's identity records, and the box may go back: this
release reads those records, still checks every key it knows, and keeps the others."""
from __future__ import annotations

import json

import pytest

from boxmunge.identity.backup_state import STATE, empty_state
from boxmunge.identity.backup_store import INSTANCE, check_record
from boxmunge.identity.journal_ship import SKIPPED, tick
from boxmunge.identity.root_dir import RootDirError
from boxmunge.identity.switch_records import SWITCHES, finish_switch, read_switches, record_switch
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _finalise_args
from tests.identity.test_instance_head import _tombstone
from tests.identity.test_reconcile import manifest

LATER = {"later": {"a": 1}}


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog", realm="blog"))
    tick(box.backups())
    _tombstone(box)
    tick(box.backups())
    return box


def _add(path, more=None) -> None:
    path.write_text(json.dumps({**json.loads(path.read_text()), **(more or LATER)}))


def _read(path) -> dict:
    return json.loads(path.read_text())


def _records(ibox):
    root = ibox.store.root.path
    return {"snapshot": next((root / "shop" / "snapshots").glob("*.json")),
            "journal": next((root / "shop" / "journal").glob("*.json")),
            "head": root / "shop" / "head.json", "instance-head": root / INSTANCE / "head.json"}


@pytest.mark.parametrize("kind", ["snapshot", "journal", "head", "instance-head"])
def test_a_record_with_a_later_key_is_read_and_its_known_keys_are_required(ibox, kind):
    record = {**_read(_records(ibox)[kind]), **LATER}
    assert check_record(kind, record, "the record") == record
    for key in set(record) - set(LATER) - {"taken_seq"}:
        with pytest.raises(RootDirError, match="not a record this release wrote"):
            check_record(kind, {k: v for k, v in record.items() if k != key}, "the record")


def test_ticks_and_a_restore_run_with_later_keys_everywhere(ibox):
    """The off-box copies too: they are shipped from these records and signed with every key."""
    for path in _records(ibox).values():
        _add(path)
    _add(ibox.store.root.path / STATE)
    ibox.later(hours=25)
    state, _ = tick(ibox.backups())
    assert state["errors"] == [] and state["failures"] == [] and state["sync_error"] is None
    snap = ibox.store.snapshot_records("shop")[0]
    assert snap["later"] == LATER["later"]
    assert Run(ibox)("shop", snap["file"], "--yes") == 0
    assert "expected_instance_head" in _finalise_args(ibox)[-1]


def test_the_state_keeps_later_keys(ibox):
    path = ibox.store.root.path / STATE
    _add(path)
    tick(ibox.backups())
    assert _read(path)["later"] == LATER["later"]
    path.write_text(json.dumps({k: v for k, v in empty_state().items() if k != "errors"}))
    with pytest.raises(RootDirError, match="not a record this release wrote"):
        tick(ibox.backups())


def test_a_skipped_ticks_record_keeps_later_keys(ibox):
    with ibox.store.lock(0, "the test"):
        tick(ibox.backups())
        path = ibox.store.root.path / SKIPPED
        since = _read(path)["since"]
        _add(path)
        ibox.later(minutes=5)
        tick(ibox.backups())
    assert (_read(path)["since"], _read(path)["later"]) == (since, LATER["later"])


def test_the_instance_head_keeps_later_keys_and_accepted_entries_theirs(ibox):
    path = ibox.store.root.path / INSTANCE / "head.json"
    _add(path)
    ibox.store.raise_instance_head(5, "a" * 64, "2026-01-01T00:00:00Z")
    assert _read(path)["later"] == LATER["later"]
    ibox.store.accept_instance_loss([{"seq": 5, "hash": "a" * 64, "at": "2026-01-01T00:00:00Z"}])
    record = _read(path)
    record["accepted"][0]["later"] = 1
    path.write_text(json.dumps(record))
    assert ibox.store.follow_instance_journal({1: "b" * 64}, 1, "b" * 64, "2026-01-02T00:00:00Z")
    record = _read(path)
    assert record["seq"] == 1 and record["later"] == LATER["later"]
    assert record["accepted"][0] == {"seq": 5, "hash": "a" * 64, "settled": True, "later": 1}


def test_the_switch_records_keep_later_keys(ibox):
    a, b = ("sha256:" + c * 64 for c in "ab")
    record_switch(ibox.store, a, b, ibox.fake.clock, state="pending")
    path = ibox.store.root.path / SWITCHES
    record = {**_read(path), **LATER}
    record["switches"][0]["later"] = 1
    path.write_text(json.dumps(record))
    finish_switch(ibox.store, "done", ibox.fake.clock)
    record_switch(ibox.store, b, a, ibox.fake.clock)
    assert _read(path)["later"] == LATER["later"]
    assert [r.get("later") for r in read_switches(ibox.store)] == [1, None]
