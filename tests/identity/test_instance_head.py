# SPDX-License-Identifier: Apache-2.0
"""The instance journal's newest head: kept from exports and retires, shipped, adopted, and
given to finalise, so a restore can't bring a retired realm back unnoticed."""
from __future__ import annotations

import json

import pytest

from boxmunge.commands import identity_admin_cmd
from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import realms, retire_ship, service
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.offbox_adopt import adopt
from boxmunge.identity.root_dir import RootDirError
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.conftest import REAL_SHIP_RETIREMENT
from tests.identity.test_identity_restore import Run, _finalise_args, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


@pytest.fixture
def two_realms(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("blog", manifest("blog"))
    return ibox


def _tombstone(ibox, realm="blog") -> dict:
    return AdminClient(ibox.fake).call("realm.tombstone", {"realm": realm, "confirm": realm})[
        "instance_journal_head"]


def _place(head) -> dict:
    return {"seq": head["seq"], "hash": head["hash"]}


def _offbox_head(ibox) -> dict:
    return json.loads(ibox.offbox.files[f"{INSTANCE}/head.json"])


def test_an_export_keeps_the_head_and_ships_it(two_realms):
    head = _tombstone(two_realms)
    state, _ = tick(two_realms.backups())
    assert _place(two_realms.store.head(INSTANCE)) == head
    assert state["offbox_head"][INSTANCE] == head and state["errors"] == []
    assert f"{INSTANCE}/head.json" in two_realms.offbox.files


def test_an_empty_instance_journal_has_no_head(two_realms):
    tick(two_realms.backups())
    assert two_realms.store.head(INSTANCE) is None and f"{INSTANCE}/head.json" not in two_realms.offbox.files


def test_a_kept_head_never_moves_back(ibox):
    assert ibox.store.raise_instance_head(5, "a" * 64, "2026-01-01T00:00:00Z")
    assert not ibox.store.raise_instance_head(4, "b" * 64, "2026-01-02T00:00:00Z")
    assert not ibox.store.raise_instance_head(5, "b" * 64, "2026-01-02T00:00:00Z")
    assert ibox.store.head(INSTANCE)["hash"] == "a" * 64


def test_an_instance_head_record_is_checked(ibox):
    ibox.store.raise_instance_head(5, "a" * 64, "2026-01-01T00:00:00Z")
    path = ibox.store.root.path / INSTANCE / "head.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "hash": "short"}))
    with pytest.raises(RootDirError, match="seq and hash"):
        ibox.store.head(INSTANCE)


def test_a_journal_that_lost_the_kept_entry_is_an_error_and_the_head_stays(two_realms):
    head = _tombstone(two_realms)
    retire_ship.keep_head(two_realms.paths, head, "2026-01-01T00:00:00Z")
    two_realms.fake.instance_journal.clear()
    state, _ = tick(two_realms.backups())
    assert [e["realm"] for e in state["errors"]] == [INSTANCE]
    assert "no longer holds entry 1" in state["errors"][0]["message"] and " Fix: " in state["errors"][0]["message"]
    assert _place(two_realms.store.head(INSTANCE)) == head


def test_a_kept_retire_makes_the_export_due_and_ships_its_head(two_realms):
    tick(two_realms.backups())
    head = _tombstone(two_realms)
    assert retire_ship.keep_head(two_realms.paths, head, "2026-01-01T00:00:00Z") == []
    # The run before never saw the realm, so only the kept head says that an export is due.
    state = two_realms.store.read_json("state.json", _state(two_realms))
    del state["realms"]["blog"]
    two_realms.store.write_json("state.json", state)
    two_realms.later(minutes=5)
    state, lines = tick(two_realms.backups())
    assert any("Exported the identity journals" in x for x in lines)
    assert state["offbox_head"][INSTANCE] == head
    two_realms.later(minutes=5)
    _, lines = tick(two_realms.backups())
    assert lines == []


def _state(ibox) -> dict:
    return json.loads((ibox.store.root.path / "state.json").read_text())


def test_offbox_adopt_takes_the_off_box_instance_head(two_realms):
    head = _tombstone(two_realms)
    tick(two_realms.backups())
    (two_realms.store.root.path / INSTANCE / "head.json").unlink()
    state = _state(two_realms)
    state["offbox_head"] = {}
    two_realms.store.write_json("state.json", state)
    shown = []
    lines, _ = adopt(two_realms.store, two_realms.offbox, two_realms.sealer, "shop", lambda _: "shop", shown.append)
    assert "  instance journal head: off-box entry 1; this box last wrote none." in shown
    assert "Adopted the off-box instance journal head (entry 1) as this box's own." in lines
    assert _state(two_realms)["offbox_head"][INSTANCE] == head
    assert _place(two_realms.store.head(INSTANCE)) == head


# ---- restore -------------------------------------------------------------------

def test_finalise_is_given_the_newest_head(two_realms):
    snap = _snapshot(two_realms)
    head = _tombstone(two_realms)
    tick(two_realms.backups())
    assert Run(two_realms)("shop", snap, "--yes") == 0
    assert _finalise_args(two_realms)[-1]["expected_instance_head"] == head


def test_a_newer_off_box_head_wins_over_the_boxs(two_realms):
    snap = _snapshot(two_realms)
    head = _tombstone(two_realms)
    tick(two_realms.backups())
    (two_realms.store.root.path / INSTANCE / "head.json").unlink()      # a box put back from an older image
    assert Run(two_realms)("shop", snap, "--yes") == 0
    assert _finalise_args(two_realms)[-1]["expected_instance_head"] == head
    assert _place(two_realms.store.head(INSTANCE)) == head


def test_differing_heads_at_one_entry_stop_the_restore_first(two_realms):
    snap = _snapshot(two_realms)
    _tombstone(two_realms)
    tick(two_realms.backups())
    path = two_realms.store.root.path / INSTANCE / "head.json"
    path.write_text(json.dumps({**json.loads(path.read_text()), "hash": "e" * 64}))
    run = Run(two_realms)
    with pytest.raises(Refused, match="instance journal head on this box and off-box are both at entry 1"):
        run("shop", snap, "--yes")
    assert run.runtime.calls == []


def test_a_new_services_empty_instance_journal_gets_the_newest_copy(two_realms):
    snap = _snapshot(two_realms)
    _tombstone(two_realms)
    tick(two_realms.backups())
    two_realms.fake.instance_journal.clear()            # the new service started its own
    run = Run(two_realms, runtime=FakeRuntime(two_realms.fake, journals={"instance.jsonl"}))
    assert run("shop", snap, "--yes") == 0
    assert "place_journal instance.jsonl" in run.runtime.calls
    assert [e["realm"] for e in two_realms.fake.instance_journal] == ["blog"]


# ---- retire --------------------------------------------------------------------

def _retire(ibox):
    return identity_admin_cmd.run_retire(ibox.paths, AdminClient(ibox.fake), "blog", "operator:ssh", lambda _: "blog")


@pytest.fixture
def units(monkeypatch):
    calls = []
    monkeypatch.setattr(identity_admin_cmd, "ship_retirement", REAL_SHIP_RETIREMENT)
    monkeypatch.setattr(service, "systemctl", lambda *a: calls.append(a) or 0)
    return calls


def test_a_retire_keeps_the_head_and_ships_at_once(two_realms, units):
    lines, _ = _retire(two_realms)
    assert _place(two_realms.store.head(INSTANCE)) == two_realms.fake.instance_head()
    assert units == [("start", service.JOURNAL_UNIT)]
    assert "Copied the journal that records this retirement." in lines


def test_a_failed_copy_never_fails_the_retire(two_realms, units, monkeypatch):
    monkeypatch.setattr(service, "systemctl", lambda *a: 1)
    lines, notices = _retire(two_realms)
    warning = next(x for x in lines if x.startswith("WARNING"))
    assert "not fully copied" in warning and "tries again by itself" in warning
    assert notices and realms.load(two_realms.paths)["realms"]["blog"]["state"] == "retired"


def test_a_skipped_copy_says_so(two_realms, units):
    with two_realms.store.lock(0, "a restore"):
        tick(two_realms.backups())
    assert "another identity backup step is running" in retire_ship.ship_now(two_realms.paths)[0]


def test_a_busy_store_is_a_warning(two_realms, monkeypatch):
    monkeypatch.setattr(retire_ship, "HEAD_WAIT", 0)
    with two_realms.store.lock(0, "a restore"):
        lines = retire_ship.keep_head(two_realms.paths, {"seq": 1, "hash": "a" * 64}, "2026-01-01T00:00:00Z")
    assert len(lines) == 1 and lines[0].startswith("WARNING: The instance journal's place could not be recorded")


def test_the_last_realms_retire_leaves_shipping_to_the_stop(ibox, units):
    ibox.deploy("blog", manifest("blog"))
    _retire(ibox)
    assert units == [] and ibox.store.head(INSTANCE)["seq"] == 1
