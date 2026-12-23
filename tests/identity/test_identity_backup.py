# SPDX-License-Identifier: Apache-2.0
"""Identity backups: snapshots, journal shipping and the journal-copy retention rule."""
from __future__ import annotations

import pytest

import json
from datetime import timedelta

from boxmunge.identity import backup_store
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup_retention import DAILY_KEEP, PRE_UPGRADE_GRACE
from boxmunge.identity.backup_state import CollectError
from boxmunge.identity.pre_upgrade import pre_upgrade
from boxmunge.identity.switch_records import record_switch
from boxmunge.identity.backup_store import INSTANCE, AgeCipher
from boxmunge.identity.journal_ship import NO_OFFBOX_WARNING, read_state, tick
from boxmunge.identity.offbox import NoOffbox
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeCipher
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    return IdentityBox(tmp_path, monkeypatch)


def _ops(fake, since=0):
    return [op for op, _ in fake.calls[since:]]


def _latest(store, owner):
    return [r for r in store.journal_records(owner) if r["role"] == "latest"]


def test_snapshot_and_journal_are_encrypted_and_the_head_recorded(ibox):
    ibox.deploy("shop", manifest("shop"))
    state, _ = tick(ibox.backups())
    [snap] = ibox.store.snapshot_records("shop")
    where = ibox.store.snapshots("shop")
    raw = where.read(snap["file"] + ".age", 1 << 20)
    body = ibox.fake.bodies[snap["file"].rsplit("-", 2)[0] + ".sqlite"]
    assert raw.startswith(FakeCipher.MAGIC) and body not in raw
    fd = ibox.store.open_plain(where, snap["file"])
    assert backup_fakes_read(fd) == body
    [copy] = _latest(ibox.store, "shop")
    assert ibox.store.journals("shop").read(copy["file"] + ".age", 1 << 20).startswith(FakeCipher.MAGIC)
    last = ibox.fake.realms["shop"].journal[-1]
    head = ibox.store.head("shop")
    assert (head["seq"], head["hash"]) == (last["seq"], last["hash"]) == (copy["last_seq"], copy["last_hash"])
    assert ibox.export_names() == []                       # the export directory is emptied
    assert "shop/head.json" in ibox.offbox.files and f"shop/snapshots/{snap['file']}.age" in ibox.offbox.files
    assert state["unshipped"] == [] and state["sync_error"] is None


def backup_fakes_read(fd):
    import os
    try:
        return b"".join(iter(lambda: os.read(fd, 65536), b""))
    finally:
        os.close(fd)


def test_journal_export_runs_right_after_every_snapshot(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("forum", manifest("forum"))
    since = len(ibox.fake.calls)
    tick(ibox.backups())
    assert _ops(ibox.fake, since) == ["health", "export.snapshot", "export.snapshot", "journal.export"]
    since = len(ibox.fake.calls)
    pre_upgrade(ibox.backups(), "sha256:" + "b" * 64, progress=lambda _t: None)
    assert _ops(ibox.fake, since) == ["realm.list", "export.snapshot", "export.snapshot", "journal.export"]


def test_age_cipher_encrypts_to_the_backup_key_on_descriptors(ibox, monkeypatch):
    from contextlib import contextmanager

    from boxmunge import backup
    ibox.paths.backup_key.write_text("# public key: age1recipient\nAGE-SECRET-KEY-1X\n")
    seen = []

    class Tools:
        paths = ibox.paths

        def pipe(self, cmd, *, stdin, stdout, timeout):
            seen.append(cmd)

    monkeypatch.setattr(backup, "_system_tools", contextmanager(lambda paths: (yield Tools())))
    AgeCipher(ibox.paths).encrypt(0, 1)
    assert seen == [["age", "--encrypt", "-r", "age1recipient"]]


def test_an_advance_ships_on_the_next_tick_and_an_idle_realm_daily(ibox):
    ibox.deploy("shop", manifest("shop"))
    uid = ibox.fake.add_user("shop", realm_admin=True)
    ibox.fake.add_user("shop", realm_admin=True)
    tick(ibox.backups())
    ibox.later(minutes=5)
    since = len(ibox.fake.calls)
    tick(ibox.backups())
    assert "journal.export" not in _ops(ibox.fake, since)             # nothing moved
    AdminClient(ibox.fake).call("member.disable", {"realm": "shop", "user_id": uid})
    ibox.later(minutes=5)
    since = len(ibox.fake.calls)
    state, _ = tick(ibox.backups())
    assert "journal.export" in _ops(ibox.fake, since)                 # within one tick (5 minutes)
    assert state["realms"]["shop"]["exported_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]
    assert ibox.store.head("shop")["seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]
    ibox.later(hours=23, minutes=45)
    since = len(ibox.fake.calls)
    tick(ibox.backups())
    assert "journal.export" not in _ops(ibox.fake, since)
    ibox.later(minutes=10)
    since = len(ibox.fake.calls)
    tick(ibox.backups())
    assert "journal.export" in _ops(ibox.fake, since)                 # 24 h idle still ships


def test_an_extending_copy_replaces_the_old_one(ibox):
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    first = _latest(ibox.store, "shop")[0]["file"]
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    tick(ibox.backups())
    records = ibox.store.journal_records("shop")
    assert [r["role"] for r in records] == ["latest"] and records[0]["file"] != first
    assert len(_latest(ibox.store, INSTANCE)) == 1


def _broken_case(ibox, tamper):
    ibox.deploy("shop", manifest("shop"))
    for _ in range(3):
        ibox.fake.add_user("shop")
    tick(ibox.backups())
    kept = _latest(ibox.store, "shop")[0]
    ibox.fake.tamper["shop"] = tamper(ibox.fake.realms["shop"].journal)
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    records = ibox.store.journal_records("shop")
    assert [r["role"] for r in records] == ["latest", "unverified"] and records[0]["file"] == kept["file"]
    [error] = state["errors"]
    assert error["realm"] == "shop" and error["seq"] == kept["last_seq"]
    assert f"realm shop no longer holds entry {kept['last_seq']}" in error["message"]
    assert ibox.store.head("shop")["seq"] == kept["last_seq"]          # the head stays at the verified copy


def test_a_truncated_copy_keeps_both_and_errors(ibox):
    _broken_case(ibox, lambda journal: [dict(x) for x in journal[:-2]])


def test_a_changed_line_keeps_both_and_errors(ibox):
    def change(journal):
        out = [dict(x) for x in journal]
        out[-1]["hash"] = "f" * 64
        return out
    _broken_case(ibox, change)


def _reanchor(ibox, superseded_seq=None, superseded_hash=None):
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    kept = _latest(ibox.store, "shop")[0]
    started = {"seq": 1, "event": "journal.started", "hash": "c" * 64, "prev": "0" * 64,
               "subject": {"superseded_file": "x.jsonl.superseded-1",
                           "superseded_last_seq": superseded_seq or kept["last_seq"],
                           "superseded_last_hash": superseded_hash or kept["last_hash"]}}
    ibox.fake.tamper["shop"] = [started]
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    return kept, state


def test_a_reanchored_journal_keeps_the_pre_anchor_copy_while_an_older_snapshot_exists(ibox):
    kept, state = _reanchor(ibox)
    roles = {r["file"]: r["role"] for r in ibox.store.journal_records("shop")}
    assert roles[kept["file"]] == "pre_anchor" and sorted(roles.values()) == ["latest", "pre_anchor"]
    assert state["errors"] == []
    backups = ibox.backups()
    backups.prune()
    assert kept["file"] in {r["file"] for r in ibox.store.journal_records("shop")}
    for snap in ibox.store.snapshot_records("shop"):                    # the last pre-anchor snapshot goes
        ibox.store.remove(ibox.store.snapshots("shop"), snap["file"])
    assert f"shop/journal/{kept['file']}" in backups.prune()
    assert [r["role"] for r in ibox.store.journal_records("shop")] == ["latest"]


def test_a_journal_started_naming_the_wrong_head_is_a_failed_extension(ibox):
    kept, state = _reanchor(ibox, superseded_seq=1, superseded_hash="d" * 64)
    assert [e["seq"] for e in state["errors"]] == [kept["last_seq"]]


def test_without_an_off_box_destination_the_same_rules_apply_locally_and_it_warns(ibox):
    ibox.deploy("shop", manifest("shop"))
    state, lines = tick(ibox.backups(offbox=NoOffbox()))
    assert NO_OFFBOX_WARNING in lines and "accept_journal_gap" in NO_OFFBOX_WARNING
    assert state["offbox"] is False and state["unshipped"] == [] and state["sync_error"] is None
    assert len(_latest(ibox.store, "shop")) == 1 and ibox.store.head("shop") is not None


def test_a_failed_off_box_copy_stays_visible_and_is_retried(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.offbox.fail = True
    state, _ = tick(ibox.backups())
    assert "could not be copied off-box" in state["sync_error"] and state["unshipped"]
    assert read_state(backup_store.Store(ibox.paths, FakeCipher()))["sync_error"] == state["sync_error"]
    ibox.offbox.fail = False
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    assert state["sync_error"] is None and state["unshipped"] == []
    assert any(k.startswith("shop/snapshots/") for k in ibox.offbox.files)


def test_daily_snapshots_are_thinned_and_pre_upgrade_ones_kept_until_superseded(ibox):
    ibox.deploy("shop", manifest("shop"))
    pin = "sha256:" + "a" * 64
    [pre] = pre_upgrade(ibox.backups(), pin, progress=lambda _t: None)
    ibox.later(minutes=1)
    [kept] = pre_upgrade(ibox.backups(), pin, progress=lambda _t: None)   # the newest of its schema stays
    for _ in range(DAILY_KEEP + 2):
        ibox.later(hours=24, seconds=1)
        tick(ibox.backups())
    kinds = [r["kind"] for r in ibox.store.snapshot_records("shop")]
    assert kinds.count("daily") == DAILY_KEEP and kinds.count("pre-upgrade") == 2
    record_switch(ibox.store, pin, "sha256:" + "c" * 64, ibox.fake.clock)
    ibox.later(days=13)
    ibox.backups().prune()
    assert pre["file"] in {r["file"] for r in ibox.store.snapshot_records("shop")}
    ibox.later(days=1, seconds=1)
    assert PRE_UPGRADE_GRACE == timedelta(days=14)
    backups = ibox.backups()
    backups.uploaded = set(read_state(ibox.store)["uploaded"])     # this box's upload ledger
    backups.prune()
    assert pre["file"] not in {r["file"] for r in ibox.store.snapshot_records("shop")}
    assert kept["file"] in {r["file"] for r in ibox.store.snapshot_records("shop")}
    assert backups.ship() is None
    assert f"shop/snapshots/{pre['file']}.age" not in ibox.offbox.files   # bounded off-box as well
    off = {k.rsplit("/", 1)[1] for k in ibox.offbox.files if k.startswith("shop/snapshots/") and k.endswith(".age")}
    assert off == {r["file"] + ".age" for r in ibox.store.snapshot_records("shop")}
    assert len(off) == DAILY_KEEP + 1


def test_prune_keeps_the_newest_pre_upgrade_snapshot_of_each_store_schema(ibox):
    """After a rollback (v3 -> A), the readable restore point (schema 4) is for a superseded
    pin; it survives the grace period, so --pre-upgrade always has a target A can read."""
    ibox.deploy("shop", manifest("shop"))
    pin_a, pin_v3, pin_c = ("sha256:" + c * 64 for c in "a3c")
    [old2] = pre_upgrade(ibox.backups(), pin_a, progress=lambda _t: None)
    ibox.later(minutes=1)
    [new2] = pre_upgrade(ibox.backups(), pin_v3, progress=lambda _t: None)
    record_switch(ibox.store, pin_a, pin_v3, ibox.fake.clock)
    ibox.fake.store_schema = 5
    ibox.later(minutes=1)
    [new3] = pre_upgrade(ibox.backups(), pin_a, progress=lambda _t: None)
    record_switch(ibox.store, pin_v3, pin_a, ibox.fake.clock)
    ibox.later(minutes=1)
    record_switch(ibox.store, pin_a, pin_c, ibox.fake.clock)      # every pin above is superseded now
    ibox.later(days=15)
    removed = ibox.backups().prune()
    left = {r["file"] for r in ibox.store.snapshot_records("shop")}
    assert new2["file"] in left and new3["file"] in left
    assert old2["file"] not in left and f"shop/snapshots/{old2['file']}" in removed


def test_pre_upgrade_prints_progress_per_realm(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.deploy("forum", manifest("forum"))
    seen = []
    records = pre_upgrade(ibox.backups(), "sha256:" + "a" * 64, progress=seen.append)
    assert seen == ["Snapshotting realm 1 of 2: forum…", "Snapshotting realm 2 of 2: shop…"]
    assert {r["kind"] for r in records} == {"pre-upgrade"} and {r["for_pin"] for r in records} == {"sha256:" + "a" * 64}
    assert _signed(ibox, "shop/head.json")["seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]


def _signed(ibox, rel):
    """The record in the signed off-box envelope at `rel` (refused unless it checks out)."""
    return ibox.sealer.unseal(ibox.offbox.files[rel], rel).record


def _offbox_journal(ibox, owner="shop"):
    return sorted(k.rsplit("/", 1)[1] for k in ibox.offbox.files if k.startswith(f"{owner}/journal/"))


def test_off_box_holds_one_latest_object_per_journal_however_often_it_ships(ibox):
    ibox.deploy("shop", manifest("shop"))
    for _ in range(6):
        ibox.fake.add_user("shop")
        ibox.later(minutes=5)
        tick(ibox.backups())
    assert _offbox_journal(ibox) == ["latest.jsonl.age", "latest.jsonl.json"]
    assert _offbox_journal(ibox, INSTANCE) == ["latest.jsonl.age", "latest.jsonl.json"]
    record = _signed(ibox, "shop/journal/latest.jsonl.json")
    assert record["file"] == "latest.jsonl" and record["last_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]
    payload = ibox.offbox.files["shop/journal/latest.jsonl.age"]
    [local] = _latest(ibox.store, "shop")
    assert payload == ibox.store.journals("shop").read(local["file"] + ".age", 1 << 20)


def test_a_broken_copy_goes_off_box_under_its_own_name_and_latest_is_kept(ibox):
    _broken_case(ibox, lambda journal: [dict(x) for x in journal[:-2]])
    names = _offbox_journal(ibox)
    [unverified] = [r for r in ibox.store.journal_records("shop") if r["role"] == "unverified"]
    assert f"{unverified['file']}.age" in names and "latest.jsonl.age" in names
    kept = _latest(ibox.store, "shop")[0]
    assert _signed(ibox, "shop/journal/latest.jsonl.json")["last_seq"] == kept["last_seq"]


def test_a_reanchor_ships_the_old_copy_under_its_name_before_replacing_latest(ibox):
    kept, _ = _reanchor(ibox)
    names = _offbox_journal(ibox)
    assert f"{kept['file']}.age" in names and f"{kept['file']}.json" in names
    assert _signed(ibox, "shop/journal/latest.jsonl.json")["first"]["event"] == "journal.started"


def test_an_off_box_latest_this_box_did_not_write_is_kept_and_named(ibox):
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    forged = json.dumps({"last_seq": 1, "last_hash": "a" * 64}).encode()     # unsigned
    ibox.offbox.files["shop/journal/latest.jsonl.json"] = forged
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    [local] = _latest(ibox.store, "shop")
    assert f"{local['file']}.age" in _offbox_journal(ibox)
    assert ibox.offbox.files["shop/journal/latest.jsonl.json"] == forged       # not overwritten
    assert any("isn't the one this box last wrote" in e["message"] for e in state["errors"])


def test_a_rebuilt_box_never_deletes_the_previous_boxs_off_box_snapshots(ibox):
    from boxmunge.identity.restore_source import apply, survey
    ibox.deploy("shop", manifest("shop"))
    for _ in range(3):
        tick(ibox.backups())
        ibox.later(hours=24, seconds=1)
    previous = {k for k in ibox.offbox.files if k.startswith("shop/snapshots/")}
    assert len(previous) == 6
    # Rebuild: empty local store and state (no upload ledger), then the restore's fetch.
    import shutil
    shutil.rmtree(ibox.store.root.path)
    assert apply(ibox.store, ibox.offbox, survey(ibox.store, ibox.offbox, ibox.sealer, "shop"), "shop")
    assert len(ibox.store.snapshot_records("shop")) == 3
    for _ in range(DAILY_KEEP + 2):                  # the new box's own dailies push the old ones out
        tick(ibox.backups())
        ibox.later(hours=24, seconds=1)
    assert len([r for r in ibox.store.snapshot_records("shop") if r["kind"] == "daily"]) == DAILY_KEEP
    assert previous <= set(ibox.offbox.files)        # the previous box's snapshots are untouched
    own = {k for k in ibox.offbox.files if k.startswith("shop/snapshots/")} - previous
    assert len(own) == 2 * DAILY_KEEP                # the new box's own are still bounded


PIN_A, PIN_B, PIN_C = ("sha256:" + c * 64 for c in "abc")


@pytest.mark.parametrize("state", ["store_too_new", "store_not_migrated", "journal_too_new"])
def test_pre_upgrade_stops_for_a_realm_that_cannot_be_snapshotted(ibox, state):
    """store_too_new and journal_too_new stop a switch; a store_not_migrated realm
    (its start-up migration failed, nothing changed) reuses the snapshot taken
    before the switch that failed (ruling 12-22)."""
    ibox.deploy("shop", manifest("shop"))
    if state != "store_not_migrated":
        ibox.fake.set_state("shop", state)
        with pytest.raises(CollectError, match=rf"shop \({state}\).*nothing was switched"):
            pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)
        return
    [taken] = pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)      # before A -> B
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    ibox.fake.set_state("shop", state)                                          # B's migration failed
    seen = []
    [reused] = pre_upgrade(ibox.backups(), PIN_A, progress=seen.append)        # B -> A (or a fixed C)
    assert reused == taken
    assert seen == [f"Realm shop: data unchanged since the pre-upgrade snapshot of {taken['taken_at']}; "
                    f"reusing it"]
    assert [r["kind"] for r in ibox.store.snapshot_records("shop")].count("pre-upgrade") == 1


def _waiting_realm(ibox) -> dict:
    """shop with one good daily snapshot, then put back and not finished; the snapshot's record."""
    ibox.deploy("shop", manifest("shop"))
    tick(ibox.backups())
    ibox.later(hours=25)
    ibox.fake.set_state("shop", "awaiting_finalise")
    return ibox.store.snapshot_records("shop")[0]


def _copies(ibox) -> int:
    return [op for op, _ in ibox.fake.calls].count("export.snapshot")


def test_a_realm_awaiting_finalise_stops_the_switch_with_the_restore_command(ibox):
    """The identity service would answer with a copy that has no place in the journal: it isn't asked."""
    attested = _waiting_realm(ibox)
    asked = _copies(ibox)
    with pytest.raises(CollectError) as stopped:
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)
    text = str(stopped.value)
    assert text.startswith("Realm shop is paused until a restore of it is finished")
    assert f"sudo boxmunge-server identity restore shop {attested['file']}" in text
    assert "nothing was switched" in text and "--pre-upgrade" not in text
    assert _copies(ibox) == asked and ibox.store.snapshot_records("shop") == [attested]


def test_a_realm_awaiting_finalise_without_a_snapshot_here_names_the_listing(ibox):
    ibox.deploy("shop", manifest("shop"))
    ibox.fake.set_state("shop", "awaiting_finalise")
    with pytest.raises(CollectError, match="nothing was switched.*No snapshot of it is kept on this box.*"
                                           "identity restore shop lists"):
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)


def test_the_daily_snapshot_waits_for_a_realm_to_be_finished(ibox):
    """No failure row beside health's own, no copy that could rotate a good one out, and one soon after."""
    attested = _waiting_realm(ibox)
    asked = _copies(ibox)
    for _ in range(9):
        state, _lines = tick(ibox.backups())
        assert state["failures"] == [] and state["errors"] == []
        ibox.later(hours=25)
    assert _copies(ibox) == asked and ibox.store.snapshot_records("shop") == [attested]
    ibox.fake.set_state("shop", "ready")
    tick(ibox.backups())
    assert len(ibox.store.snapshot_records("shop")) == 2


def test_a_copy_with_no_place_in_the_journal_is_never_stored(ibox):
    attested = _waiting_realm(ibox)
    with pytest.raises(CollectError, match="can't be tied to its journal, so it was not kept.*identity restore shop"):
        ibox.backups().snapshot("shop", "pre-upgrade", PIN_A)
    assert ibox.store.snapshot_records("shop") == [attested] and ibox.backups().export.names() == []


def test_reuse_is_refused_without_a_snapshot_from_the_last_switch(ibox):
    ibox.deploy("shop", manifest("shop"))
    pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    record_switch(ibox.store, PIN_B, PIN_C, ibox.fake.clock)                    # a later switch took none
    ibox.fake.set_state("shop", "store_not_migrated")
    with pytest.raises(CollectError, match="shop .store_not_migrated. has no pre-upgrade snapshot from the last"):
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)


def test_a_sign_out_journaled_after_the_snapshot_still_reuses_it(ibox):
    """Lines between the snapshot and the stop are what finalise replays: no refusal."""
    ibox.deploy("shop", manifest("shop"))
    [taken] = pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    ibox.fake.journal(ibox.fake.realms["shop"], "session.ended", {"user_id": "01JA0000000000000000000000", "sid": "01JA0000000000000000000001"})                # signed out before the stop
    ibox.fake.set_state("shop", "store_not_migrated")
    [reused] = pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)
    assert reused == taken


def test_reuse_is_refused_when_the_journal_head_is_not_intact(ibox, monkeypatch):
    ibox.deploy("shop", manifest("shop"))
    pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    ibox.fake.set_state("shop", "store_not_migrated")
    real = ibox.fake.op_health

    def health(args):
        doc = real(args)
        for row in doc["realms"]:
            row["journal_head_ok"] = False
        return doc
    monkeypatch.setattr(ibox.fake, "op_health", health)
    with pytest.raises(CollectError, match="journal_head_ok False, not true.*nothing was switched"):
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)


def test_a_reused_snapshot_is_kept_while_the_pin_it_stands_in_for_is_live(ibox):
    ibox.deploy("shop", manifest("shop"))
    [taken] = pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    ibox.fake.set_state("shop", "store_not_migrated")
    pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)
    record_switch(ibox.store, PIN_B, PIN_A, ibox.fake.clock, reused={"shop": taken["file"]})
    ibox.later(days=30)
    ibox.backups().prune()
    assert taken["file"] in {r["file"] for r in ibox.store.snapshot_records("shop")}   # A is live: kept
    ibox.fake.set_state("shop", "ready")
    [newer] = pre_upgrade(ibox.backups(), PIN_C, progress=lambda _t: None)   # the newest of schema 4 now
    record_switch(ibox.store, PIN_A, PIN_C, ibox.fake.clock)                    # A superseded too
    ibox.later(days=15)
    ibox.backups().prune()
    left = {r["file"] for r in ibox.store.snapshot_records("shop")}
    assert taken["file"] not in left and newer["file"] in left


def _failed_b_switch(ibox):
    """A -> B: shop snapshotted for B, then its migration failed under B."""
    ibox.deploy("shop", manifest("shop"))
    [taken] = pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock)
    ibox.fake.set_state("shop", "store_not_migrated")
    return taken


def _head_ok(ibox, monkeypatch, value):
    real = ibox.fake.op_health

    def health(args):
        doc = real(args)
        for row in doc["realms"]:
            row["journal_head_ok"] = value
        return doc
    monkeypatch.setattr(ibox.fake, "op_health", health)


def test_reuse_is_refused_when_health_cannot_vouch_for_the_journal_head(ibox, monkeypatch):
    _failed_b_switch(ibox)
    _head_ok(ibox, monkeypatch, None)
    with pytest.raises(CollectError, match="journal_head_ok None, not true"):
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)


def test_reuse_is_refused_when_the_exported_journal_does_not_hold_the_snapshot_head(ibox):
    taken = _failed_b_switch(ibox)
    ibox.store.write_snapshot_record({**taken, "journal_head": {"seq": taken["journal_head"]["seq"],
                                                                "hash": "f" * 64}})
    with pytest.raises(CollectError, match="does not hold the snapshot's head.*nothing was switched"):
        pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None)


def test_reuse_goes_ahead_when_the_exported_journal_extends_the_snapshot_head(ibox):
    taken = _failed_b_switch(ibox)
    ibox.fake.journal(ibox.fake.realms["shop"], "session.ended", {"user_id": "01JA0000000000000000000000", "sid": "01JA0000000000000000000001"})
    assert pre_upgrade(ibox.backups(), PIN_A, progress=lambda _t: None) == [taken]


@pytest.mark.parametrize("state, reuses", [("pending", True), ("failed", True), ("done", False)])
def test_an_offline_switch_reuses_only_a_switch_that_never_served(ibox, state, reuses):
    from boxmunge.identity.pre_upgrade import pre_upgrade_offline
    ibox.deploy("shop", manifest("shop"))
    [taken] = pre_upgrade(ibox.backups(), PIN_B, progress=lambda _t: None)
    record_switch(ibox.store, PIN_A, PIN_B, ibox.fake.clock, state=state)
    ids = {"shop": taken["realm_id"]}
    if reuses:
        assert pre_upgrade_offline(ibox.backups(), PIN_B, ids, lambda _t: None) == [taken]
    else:
        with pytest.raises(CollectError, match="served realm shop after its switch finished.*daily snapshot"):
            pre_upgrade_offline(ibox.backups(), PIN_B, ids, lambda _t: None)


@pytest.mark.parametrize("value", [True, False, "2", -1, 2.0, None, "missing"])
def test_a_snapshot_record_needs_a_whole_store_schema(ibox, value):
    """A restore compares store_schema with the identity service's to pick a readable snapshot."""
    from boxmunge.identity.root_dir import RootDirError
    ibox.deploy("shop", manifest("shop"))
    [record] = pre_upgrade(ibox.backups(), "sha256:" + "a" * 64, progress=lambda _t: None)
    assert backup_store.check_record("snapshot", record, "off-box record") == record
    bad = {k: v for k, v in record.items() if k != "store_schema"}
    if value != "missing":
        bad["store_schema"] = value
    with pytest.raises(RootDirError, match="not a record this release wrote"):
        backup_store.check_record("snapshot", bad, "off-box record")
    with pytest.raises(RootDirError):
        ibox.store.write_snapshot_record(bad)
