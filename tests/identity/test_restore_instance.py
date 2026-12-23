# SPDX-License-Identifier: Apache-2.0
"""A restore on a box whose instance journal has entries of its own, which no copy extends."""
from __future__ import annotations

import pytest

from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.restore_finalise import Refused
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _finalise_args, _snapshot
from tests.identity.test_reconcile import manifest


def _created(slug: str, realm_id: str) -> dict:
    return {"event": "realm.created", "realm": slug, "realm_id": realm_id, "at": "2026-01-01T00:00:00Z"}


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    """Realm shop, its creation in the instance journal, and every copy shipped off-box."""
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.fake.instance_journal[:] = [_created("shop", box.fake.realms["shop"].realm_id), _created("wiki", "rlm_wiki")]
    return box


def _forget_own_copies(ibox) -> None:
    """The box's own instance copies and head go, as on a rebuilt box."""
    where = ibox.store.journals(INSTANCE)
    for r in ibox.store.journal_records(INSTANCE):
        ibox.store.remove(where, r["file"])
    (ibox.store.root.path / INSTANCE / "head.json").unlink()


@pytest.mark.parametrize("created", [1, 3])     # before and past the end of the previous box's journal
def test_a_rebuilt_box_with_realms_of_its_own_is_told_to_restore_first(ibox, created):
    snap = _snapshot(ibox)
    _forget_own_copies(ibox)
    ibox.fake.instance_journal[:] = [_created(f"new{i}", f"rlm_new{i}") for i in range(created)]
    run = Run(ibox, answers=["shop", "shop"])
    with pytest.raises(Refused, match="doesn't name the realm in this snapshot.*Nothing was restored.*"
                                      "Restore before you deploy on a rebuilt box"):
        run("shop", snap)
    assert run.runtime.calls == [] and _finalise_args(ibox) == [] and len(run.asked) == 1


def test_a_shorter_off_box_copy_is_seen_beside_the_boxs_own_newer_one(ibox):
    snap = _snapshot(ibox)
    shipped = dict(ibox.offbox.files)
    _forget_own_copies(ibox)
    ibox.fake.instance_journal[:] = [_created(f"new{i}", f"rlm_new{i}") for i in range(3)]
    ibox.later(minutes=5)
    tick(ibox.backups())                        # the box now keeps a copy of its own journal
    ibox.offbox.files.update(shipped)
    run = Run(ibox)
    with pytest.raises(Refused, match="doesn't name the realm in this snapshot"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


def test_equal_heads_that_differ_name_the_rebuilt_box_too(ibox):
    snap = _snapshot(ibox)
    _forget_own_copies(ibox)
    ibox.store.raise_instance_head(2, "e" * 64, "2026-01-01T00:00:00Z")
    with pytest.raises(Refused, match="both at entry 2.*Restore before you deploy on a rebuilt box"):
        Run(ibox)("shop", snap, "--yes")


def _diverged(ibox) -> str:
    """This box's journal names the realm but went another way than the kept copy (to entry 2)."""
    snap = _snapshot(ibox)
    ibox.fake.instance_journal[1:] = [_created("docs", "rlm_docs"), _created("news", "rlm_news")]
    return snap


def test_a_copy_that_holds_the_entry_but_cannot_be_put_down_is_said_to(ibox):
    snap = _diverged(ibox)
    run = Run(ibox, answers=["shop"])
    with pytest.raises(Refused, match="wasn't accepted. Nothing was restored"):
        run("shop", snap)
    assert "holds entry 2, the newest one recorded, but it can't be put down" in run.text()
    assert "Neither this box" not in run.text() and run.runtime.calls == []


def test_going_on_without_it_keeps_the_boxs_own_journal(ibox):
    snap = _diverged(ibox)
    run = Run(ibox, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    [args] = _finalise_args(ibox)
    assert "expected_instance_head" not in args and "place_journal instance.jsonl" not in run.runtime.calls


def test_a_journal_that_holds_the_entry_and_went_on_is_not_asked_about(ibox):
    snap = _snapshot(ibox)
    ibox.fake.instance_journal.append(_created("docs", "rlm_docs"))
    assert Run(ibox)("shop", snap, "--yes") == 0
    assert _finalise_args(ibox)[0]["expected_instance_head"]["seq"] == 2
