# SPDX-License-Identifier: Apache-2.0
"""journal.export's per-realm reports (contract 2.3) in the shipping tick and before an image switch."""
from __future__ import annotations

import pytest

from boxmunge.identity.backup import CollectError, pre_upgrade
from boxmunge.identity.journal_ship import read_state, tick
from tests.identity.backup_box import IdentityBox
from tests.identity.export_2_3 import report
from tests.identity.test_reconcile import manifest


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
    assert two.store.journal_records("blog")


def test_an_image_switch_stops_when_a_realms_journal_is_not_copied(two, monkeypatch):
    report(monkeypatch, two.fake, "blog", copied=False)
    with pytest.raises(CollectError, match="Realm blog.*couldn't be copied.*nothing was switched"):
        pre_upgrade(two.backups(), "sha256:" + "a" * 64, progress=lambda _t: None)
