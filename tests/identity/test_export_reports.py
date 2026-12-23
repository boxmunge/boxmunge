# SPDX-License-Identifier: Apache-2.0
"""journal.export's per-realm reports (contract 2.3) in the shipping tick and before an image switch."""
from __future__ import annotations

import pytest

from boxmunge.identity.backup_state import CollectError
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.switch_records import record_switch
from boxmunge.identity.journal_ship import read_state, tick
from tests.identity.backup_box import IdentityBox
from tests.identity.export_faults import report
from tests.identity.test_reconcile import manifest

PIN_A, PIN_B = (f"sha256:{c * 64}" for c in "ab")


@pytest.fixture
def two(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("blog", manifest("blog"))
    return box


def test_a_journal_that_cannot_be_copied_is_an_error_and_the_rest_ship(two, monkeypatch):
    with monkeypatch.context() as m:
        report(m, two.fake, "blog", copied=False)
        state, _ = tick(two.backups())
        [error] = state["errors"]
        assert error["realm"] == "blog" and "couldn't be copied" in error["message"]
        assert "Fix: Restore the journal." in error["message"]
        assert state["realms"]["blog"]["exported_seq"] is None
        assert state["realms"]["shop"]["exported_seq"] is not None
        assert two.store.journal_records("shop") and not two.store.journal_records("blog")
        assert two.export_names() == []
    two.later(minutes=5)
    tick(two.backups())             # never exported, so it is tried again at once
    state = read_state(two.store)
    assert state["errors"] == [] and state["realms"]["blog"]["exported_seq"] is not None


@pytest.mark.parametrize("flush, errors", [("failed", ["blog"]), ("not_ready", [])])
def test_a_failed_flush_is_an_error_and_the_copy_is_still_kept(two, monkeypatch, flush, errors):
    report(monkeypatch, two.fake, "blog", copied=True, flush=flush)
    state, _ = tick(two.backups())
    assert [e["realm"] for e in state["errors"]] == errors
    assert all(" Fix: " in e["message"] for e in state["errors"])
    assert two.store.journal_records("blog")


def test_an_image_switch_stops_when_a_realms_journal_is_not_copied(two, monkeypatch):
    report(monkeypatch, two.fake, "blog", copied=False)
    with pytest.raises(CollectError, match="Realm blog.*couldn't be copied.*nothing was switched"):
        pre_upgrade(two.backups(), PIN_B, progress=lambda _t: None)


def test_an_image_switch_names_a_realm_the_export_left_out(two, monkeypatch):
    real, realm_id = two.fake.op_journal_export, two.fake.realms["blog"].realm_id

    def without_blog(args):
        result = real(args)
        result["files"] = [f for f in result["files"] if f["journal"] != realm_id]
        return result
    monkeypatch.setattr(two.fake, "op_journal_export", without_blog)
    with pytest.raises(CollectError, match="^Realm blog's journal was not in the export. .*nothing was switched"):
        pre_upgrade(two.backups(), PIN_B, progress=lambda _t: None)


def test_a_failed_flush_is_not_taken_for_a_journal_that_does_not_extend(two, monkeypatch):
    pre_upgrade(two.backups(), PIN_B, progress=lambda _t: None)
    record_switch(two.store, PIN_A, PIN_B, two.fake.clock)
    two.fake.set_state("blog", "store_not_migrated")
    report(monkeypatch, two.fake, "blog", copied=True)
    records = pre_upgrade(two.backups(), PIN_A, progress=lambda _t: None)
    assert {r["realm"] for r in records} == {"shop", "blog"}
