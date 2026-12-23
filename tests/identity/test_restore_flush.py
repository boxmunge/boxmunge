# SPDX-License-Identifier: Apache-2.0
"""The journal flush before a restore replaces a realm's store (contract v2 §9.2)."""
from __future__ import annotations

import pytest

from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import restore_flush
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.restore_flush import Flushed
from tests.identity.backup_box import IdentityBox
from tests.identity.export_faults import report
from tests.identity.fake_idp_apply import Refuse
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def shop(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    monkeypatch.setattr(restore_flush, "SETTLE_SECONDS", 0)
    return box


def _pending(box, monkeypatch, *values):
    """`health` reports these for realm shop, one per call after the first (which run() makes
    for the store schema); the last one repeats."""
    left, real, calls = list(values), box.fake.op_health, []

    def op_health(args):
        result = real(args)
        calls.append(1)
        if len(calls) > 1:
            result["realms"][0]["journal_pending"] = left.pop(0) if len(left) > 1 else left[0]
        return result
    monkeypatch.setattr(box.fake, "op_health", op_health)


def test_the_journal_is_flushed_and_checked_before_the_service_stops(shop):
    snap, seen = _snapshot(shop), []
    run = Run(shop)
    stop = run.runtime.stop
    run.runtime.stop = lambda: (seen.extend(op for op, _ in shop.fake.calls), stop())
    shop.fake.calls.clear()
    assert run("shop", snap, "--yes") == 0
    assert seen[-2:] == ["journal.export", "health"]
    assert shop.export_names() == []            # the flush leaves no copies behind


def test_entries_that_stay_unwritten_stop_yes_before_anything_is_replaced(shop, monkeypatch):
    snap = _snapshot(shop)
    _pending(shop, monkeypatch, 2)
    run = Run(shop)
    with pytest.raises(Refused, match="2 journal entries of realm shop.*--yes stops here. Nothing was restored"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


def test_the_owner_can_restore_without_the_unwritten_entries(shop, monkeypatch):
    snap = _snapshot(shop)
    _pending(shop, monkeypatch, 2)
    refused = Run(shop, answers=["shop", "no"])
    with pytest.raises(Refused, match="Nothing was restored"):
        refused("shop", snap)
    assert refused.runtime.calls == []
    run = Run(shop, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    assert "to restore without them" in run.asked[1]


def test_a_store_that_cannot_be_checked_is_replaced_only_with_the_owners_consent(shop, monkeypatch):
    snap = _snapshot(shop)
    _pending(shop, monkeypatch, None)
    scripted = Run(shop)
    with pytest.raises(Refused, match="can't say whether.*--yes stops here. Nothing was restored"):
        scripted("shop", snap, "--yes")
    assert scripted.runtime.calls == []
    assert Run(shop, answers=["shop", "shop"])("shop", snap) == 0


def test_a_line_staged_meanwhile_is_waited_for(shop, monkeypatch):
    monkeypatch.setattr(restore_flush, "SETTLE_SECONDS", 10)
    _pending(shop, monkeypatch, 1, 1, 0)
    shop.fake.op_health({})         # stands in for run()'s first call
    slept = []
    assert restore_flush.flush(shop.paths, AdminClient(shop.fake), "shop", sleep=slept.append,
                               clock=lambda: 0.0) == Flushed(0)
    assert slept == [1, 1]


def test_a_refused_flush_asks_at_once_and_says_why(shop, monkeypatch):
    monkeypatch.setattr(restore_flush, "SETTLE_SECONDS", 10)
    snap = _snapshot(shop)
    _pending(shop, monkeypatch, 2)

    def refuse(args):
        raise Refuse("internal", None, "the journal disk is full", "Free disk space.")
    monkeypatch.setattr(shop.fake, "op_journal_export", refuse)
    with pytest.raises(Refused, match="2 journal entries.*refused to write them.*the journal disk is full"):
        Run(shop)("shop", snap, "--yes")
    flushed = restore_flush.flush(shop.paths, AdminClient(shop.fake), "shop",
                                  sleep=lambda _s: pytest.fail("waited"))
    assert flushed.left == 2 and "the journal disk is full" in flushed.refused


def test_copies_that_cannot_be_cleared_stop_the_restore_with_a_reason(shop, monkeypatch):
    snap = _snapshot(shop)

    def fail(*_a, **_k):
        raise PermissionError("export: permission denied")
    monkeypatch.setattr(restore_flush.RootDir, "remove_name", fail)
    run = Run(shop)
    with pytest.raises(Refused, match="could not be cleared.*permission denied.*Nothing was restored"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


def test_a_realm_not_on_this_box_has_nothing_to_flush(shop):
    assert restore_flush.flush(shop.paths, AdminClient(shop.fake), "blog") == Flushed(0)


@pytest.mark.parametrize("copied", [True, False])
def test_a_realm_the_export_reports_needs_the_owner_even_with_nothing_waiting(shop, monkeypatch, copied):
    snap = _snapshot(shop)
    report(monkeypatch, shop.fake, "shop", copied=copied)
    scripted = Run(shop)
    with pytest.raises(Refused, match="can't say whether.*the store is locked.*Nothing was restored"):
        scripted("shop", snap, "--yes")
    assert scripted.runtime.calls == []
    assert Run(shop, answers=["shop", "shop"])("shop", snap) == 0


def test_another_realm_the_export_reports_does_not_stop_this_one(shop, monkeypatch):
    shop.deploy("blog", manifest("blog"))
    snap = _snapshot(shop)
    report(monkeypatch, shop.fake, "blog", copied=False)
    assert Run(shop)("shop", snap, "--yes") == 0


def test_a_refused_flush_with_nothing_waiting_goes_on(shop, monkeypatch):
    snap = _snapshot(shop)

    def refuse(args):
        raise Refuse("internal", None, "the export directory is full", "Free disk space.")
    monkeypatch.setattr(shop.fake, "op_journal_export", refuse)
    assert Run(shop)("shop", snap, "--yes") == 0
