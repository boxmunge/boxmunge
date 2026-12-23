# SPDX-License-Identifier: Apache-2.0
"""An accepted loss of instance-journal entries ends; one that isn't accepted stays an error."""
from __future__ import annotations

import json
import shutil

import pytest

from boxmunge.commands.identity_restore import Refused
from boxmunge.health_checks.identity_findings import Findings
from boxmunge.health_checks.identity_journal import shipping_findings
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_ship import read_state, tick
from boxmunge.identity.offbox import NoOffbox
from boxmunge.identity.offbox_adopt import AdoptRefused, adopt
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run, _finalise_args, _snapshot
from tests.identity.test_instance_head import _place, _state, _tombstone
from tests.identity.test_reconcile import manifest


@pytest.fixture
def shipped(tmp_path, monkeypatch):
    """Two retires copied off-box (the head is entry 2), and a snapshot of shop."""
    ibox = IdentityBox(tmp_path, monkeypatch)
    for name in ("shop", "blog"):
        ibox.deploy(name, manifest(name))
    _tombstone(ibox, "blog")
    _retired(ibox, "wiki")
    snap = _snapshot(ibox)
    assert ibox.store.head(INSTANCE)["seq"] == 2
    return ibox, snap


def _retired(ibox, realm) -> None:
    """Another realm's tombstone is journaled."""
    ibox.fake.instance_journal.append({"event": "realm.tombstoned", "realm": realm, "realm_id": f"rlm_{realm}",
                                       "at": "2026-01-01T00:00:00Z"})
    ibox.store.raise_instance_head(*_place(ibox.fake.instance_head()).values(), at="2026-01-01T00:00:00Z")


def _lose(ibox, keep=0) -> dict:
    """The service's instance journal goes back to its first `keep` entries; the next run's state."""
    del ibox.fake.instance_journal[keep:]
    return _next_run(ibox, hours=24)


def _next_run(ibox, offbox=None, **delta) -> dict:
    ibox.later(**(delta or {"minutes": 5}))
    return tick(ibox.backups(offbox))[0]


def _lost(state) -> list[str]:
    return [e["message"] for e in state["errors"] if e["realm"] == INSTANCE]


def _off_head(ibox) -> dict:
    return _place(ibox.sealer.unseal(ibox.offbox.files[f"{INSTANCE}/head.json"], f"{INSTANCE}/head.json").record)


def _adopt(ibox, typed="shop", offbox=None):
    out, prompts = [], []

    def ask(prompt):
        prompts.append(prompt)
        return typed
    return *adopt(ibox.store, offbox or ibox.offbox, ibox.sealer, "shop", ask, out.append), "\n".join(out), prompts


def test_the_error_names_the_command_and_stays_at_every_export(shipped):
    ibox, _ = shipped
    [message] = _lost(_lose(ibox))
    assert "no longer holds entry 2" in message
    assert "sudo boxmunge-server identity offbox-adopt <realm>" in message
    assert _lost(_next_run(ibox, hours=24)) == [message]
    assert ibox.store.head(INSTANCE)["seq"] == 2 and _off_head(ibox)["seq"] == 2
    found = Findings()
    shipping_findings(read_state(ibox.store), {}, ibox.fake.clock, found)
    assert len([1 for f in found.items if "offbox-adopt <realm>" in str(f)]) == 1


@pytest.mark.parametrize("keep", [0, 1])
def test_accepting_in_a_restore_ends_it(shipped, keep):
    ibox, snap = shipped
    _lose(ibox, keep)
    lost = _place(ibox.store.head(INSTANCE))
    shutil.rmtree(ibox.store.root.path / INSTANCE / "journal")      # no copy here that could be put back
    for name in [n for n in ibox.offbox.files if n.startswith(f"{INSTANCE}/journal/")]:
        del ibox.offbox.files[name]
    state = _state(ibox)
    del state["offbox_latest"][INSTANCE]
    ibox.store.write_json("state.json", state)
    run = Run(ibox, answers=["shop", "shop"])
    assert run("shop", snap) == 0 and len(run.asked) == 2
    assert any(f"lacks entry 2 (hash {lost['hash']})" in n for n in run.notices)
    assert _off_head(ibox) == lost
    state = _next_run(ibox)
    assert state["errors"] == []
    now = ibox.store.head(INSTANCE)
    assert now["seq"] == keep and _off_head(ibox) == _place(now)
    assert now["accepted"] == [{**lost, "settled": True}]
    assert state["last_export_at"] == _next_run(ibox)["last_export_at"]       # followed once, not at every run
    again = Run(ibox, answers=["shop"])
    assert again("shop", snap) == 0 and len(again.asked) == 1


def test_a_second_restore_before_the_next_export_does_not_ask_again(shipped):
    ibox, snap = shipped
    ibox.store.raise_instance_head(9, "9" * 64, "2026-01-01T00:00:00Z")     # an entry no copy has
    assert Run(ibox, answers=["shop", "shop"])("shop", snap) == 0
    again = Run(ibox, answers=["shop"])
    assert again("shop", snap) == 0 and len(again.asked) == 1
    assert "expected_instance_head" not in _finalise_args(ibox)[-1]


def test_an_acceptance_in_a_restore_that_fails_clears_nothing(shipped):
    ibox, snap = shipped
    ibox.store.raise_instance_head(9, "9" * 64, "2026-01-01T00:00:00Z")
    ibox.fake.refuse_next["restore.finalise"] = ("conflict", "/args/replay_until_seq", "No.", "Fix it.")
    with pytest.raises(Refused, match="stays paused"):
        Run(ibox, answers=["shop", "shop"])("shop", snap)
    assert "accepted" not in ibox.store.head(INSTANCE)
    assert "no longer holds entry 9" in _lost(_next_run(ibox, hours=24))[0]
    assert _off_head(ibox)["seq"] == 2


def test_offbox_adopt_accepts_it_with_one_typed_name(shipped):
    ibox, _ = shipped
    _lose(ibox)
    lost = _off_head(ibox)
    lines, notices, text, prompts = _adopt(ibox)
    assert "lacks entry 2" in text and "a realm was retired" in text and "identity restore shop" in text
    [prompt] = prompts
    assert "adopt these off-box records and accept that loss" in prompt
    assert any(f"hash {lost['hash']}" in n for n in notices)
    assert _off_head(ibox) == lost
    state = _next_run(ibox)
    assert state["errors"] == [] and ibox.store.head(INSTANCE)["seq"] == 0 == _off_head(ibox)["seq"]
    assert "accepted" not in json.dumps(ibox.sealer.unseal(ibox.offbox.files[f"{INSTANCE}/head.json"],
                                                           f"{INSTANCE}/head.json").record)
    records = ibox.store.journal_records(INSTANCE)
    assert [r["last_seq"] for r in records if r["role"] == "latest"] == [0]
    assert 2 in [r["last_seq"] for r in records if r["role"] == "pre_anchor"]       # the old copy is kept


def test_offbox_adopt_declined_changes_nothing(shipped):
    ibox, _ = shipped
    _lose(ibox)
    before = (ibox.store.root.path / INSTANCE / "head.json").read_text(), _state(ibox)
    with pytest.raises(AdoptRefused, match="Nothing was adopted"):
        _adopt(ibox, typed="no")
    assert ((ibox.store.root.path / INSTANCE / "head.json").read_text(), _state(ibox)) == before
    assert _lost(_next_run(ibox, hours=24))


def test_offbox_adopt_accepts_a_loss_without_an_off_box_store(tmp_path, monkeypatch):
    ibox = IdentityBox(tmp_path, monkeypatch)
    for name in ("shop", "blog"):
        ibox.deploy(name, manifest(name))
    _tombstone(ibox)
    tick(ibox.backups(NoOffbox()))
    ibox.fake.instance_journal.clear()
    assert _lost(_next_run(ibox, NoOffbox(), hours=24))
    _, notices, _, prompts = _adopt(ibox, offbox=NoOffbox())
    assert "to accept that loss" in prompts[0] and "off-box" not in prompts[0] and len(notices) == 1
    assert _next_run(ibox, NoOffbox())["errors"] == []
    with pytest.raises(AdoptRefused, match="nothing to adopt"):
        _adopt(ibox, offbox=NoOffbox())


def test_a_box_put_back_from_an_older_image_adopts_the_newer_off_box_head(shipped):
    """The box's records and journal are one retire behind the off-box ones, and it retires another realm since."""
    ibox, _ = shipped
    image = ibox.store.root.path.parent / "image"
    shutil.copytree(ibox.store.root.path, image)
    _retired(ibox, "docs")
    _next_run(ibox)
    assert _off_head(ibox)["seq"] == 3
    shutil.rmtree(ibox.store.root.path)
    image.rename(ibox.store.root.path)
    ibox.fake.instance_journal.pop()
    state = _next_run(ibox, hours=24)
    assert _off_head(ibox)["seq"] == 3
    _, notices, text, _ = _adopt(ibox)
    assert "lacks entry 3" in text and any("lacks entry 3" in n for n in notices)
    state = _next_run(ibox)
    assert state["errors"] == [] and _off_head(ibox)["seq"] == 2 == ibox.store.head(INSTANCE)["seq"]


def test_a_later_loss_is_reported_afresh(shipped):
    ibox, _ = shipped
    _lose(ibox, 1)
    _adopt(ibox)
    assert _next_run(ibox)["errors"] == []
    _retired(ibox, "docs")
    assert _next_run(ibox)["errors"] == [] and ibox.store.head(INSTANCE)["seq"] == 2
    [message] = _lost(_lose(ibox, 1))
    assert "no longer holds entry 2" in message and _off_head(ibox)["seq"] == 2
    _, notices, _, _ = _adopt(ibox)
    assert any("lacks entry 2" in n for n in notices)
    assert _next_run(ibox)["errors"] == [] and len(ibox.store.head(INSTANCE)["accepted"]) == 2


def test_an_accepted_entry_the_journal_still_holds_is_not_accepted_for_later(shipped):
    ibox, _ = shipped
    ibox.store.accept_instance_loss([ibox.store.head(INSTANCE)])
    assert _next_run(ibox)["errors"] == [] and "accepted" not in ibox.store.head(INSTANCE)
    assert _lost(_lose(ibox))
