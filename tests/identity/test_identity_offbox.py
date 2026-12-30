# SPDX-License-Identifier: Apache-2.0
"""The off-box identity stream: signed records, the overwrite guards, deletes and re-baselining."""
from __future__ import annotations

import os
import shutil

import pytest

from boxmunge.identity.backup_retention import LONE_PAYLOAD_GRACE
from boxmunge.identity.backup_store import INSTANCE
from boxmunge.identity.journal_ship import read_state, tick
from boxmunge.identity.offbox import OffboxError
from boxmunge.identity.offbox_adopt import AdoptRefused, adopt
from boxmunge.identity.offbox_seal import Sealer, SealRefused
from boxmunge.identity.restore_source import survey
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeOffbox
from tests.identity.test_reconcile import manifest
from tests.snapshot_signing_helpers import key_of


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    return box


def _advance(ibox, **delta):
    ibox.fake.add_user("shop")
    ibox.later(**(delta or {"minutes": 5}))
    return tick(ibox.backups())[0]


def _signed(ibox, rel):
    return ibox.sealer.unseal(ibox.offbox.files[rel], rel)


def _messages(state):
    return " ".join(e["message"] for e in state["errors"])


# ---- signed records ---------------------------------------------------------------

def test_every_off_box_record_is_signed_and_names_its_payload(ibox):
    tick(ibox.backups())
    records = [k for k in ibox.offbox.files if k.endswith(".json")]
    assert records and all(_signed(ibox, rel).trusted for rel in records)
    opened = _signed(ibox, "shop/journal/latest.jsonl.json")
    payload = ibox.offbox.files["shop/journal/latest.jsonl.age"]
    import hashlib
    assert opened.payload == {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}
    with pytest.raises(SealRefused, match="signed for another object"):    # moved to another name
        ibox.sealer.unseal(ibox.offbox.files["shop/head.json"], "forum/head.json")


def test_a_changed_or_unsigned_record_is_refused(ibox):
    tick(ibox.backups())
    raw = ibox.offbox.files["shop/head.json"]
    with pytest.raises(SealRefused, match="signed for another object"):
        ibox.sealer.unseal(raw.replace(b'\\"seq\\":', b'\\"seq\\":1'), "shop/head.json")
    with pytest.raises(SealRefused, match="unsigned"):
        ibox.sealer.unseal(b'{"realm": "shop", "seq": 1}', "shop/head.json")


def test_a_record_signed_by_another_key_opens_untrusted(ibox):
    from boxmunge import backup_signing_key as bk
    tick(ibox.backups())
    before = key_of(ibox.paths.backup_signing_key).fingerprint
    bk.rotate(ibox.paths, distrust_old=True)                             # the key differs now
    opened = Sealer(ibox.paths).unseal(ibox.offbox.files["shop/head.json"], "shop/head.json")
    assert not opened.trusted and opened.signer == before
    with pytest.raises(SealRefused, match="doesn't check out"):          # its own signature still must hold
        Sealer(ibox.paths).unseal(ibox.offbox.files["shop/head.json"].replace(b'"sig\\":\\"', b'"sig\\":\\"A'),
                                "shop/head.json")


# ---- head.json and latest.jsonl guards ----------------------------------------------

def test_an_off_box_head_this_box_did_not_write_is_kept_and_named(ibox):
    tick(ibox.backups())
    other = Sealer(ibox.paths).seal("shop/head.json", {**ibox.store.head("shop"), "seq": 99, "hash": "b" * 64}, None)
    ibox.offbox.files["shop/head.json"] = other                         # signed, but not what this box wrote
    state = _advance(ibox)
    assert ibox.offbox.files["shop/head.json"] == other
    head = ibox.store.head("shop")
    own = f"shop/head-{head['seq']}-{head['hash'][:12]}.json"
    assert _signed(ibox, own).record == head
    assert "offbox-adopt shop" in _messages(state) and "journal head of realm shop wasn't overwritten" in _messages(state)


def test_the_off_box_head_never_goes_lower(ibox):
    tick(ibox.backups())
    _advance(ibox)
    shipped = _signed(ibox, "shop/head.json").record
    lower = {**shipped, "seq": shipped["seq"] - 1, "hash": "c" * 64}
    ibox.store.set_head(lower)                                          # a rolled-back head on the box
    backups = ibox.backups()
    backups.load(read_state(ibox.store))
    backups.unshipped = ["head shop"]
    assert backups.ship() is None
    assert _signed(ibox, "shop/head.json").record == shipped
    assert "this box's head is lower" in backups.errors[0]["message"]


def test_a_changed_off_box_journal_payload_is_never_overwritten(ibox):
    tick(ibox.backups())
    ibox.offbox.files["shop/journal/latest.jsonl.age"] = b"AGEFAKE1tampered"
    state = _advance(ibox)
    assert ibox.offbox.files["shop/journal/latest.jsonl.age"] == b"AGEFAKE1tampered"
    assert "payload isn't the one its record names" in _messages(state)


def test_a_half_done_overwrite_is_recognised_on_retry(ibox):
    tick(ibox.backups())

    class PayloadThenFail(FakeOffbox):
        def upload(self, rel, fd):
            if rel == "shop/journal/latest.jsonl.json":
                raise OffboxError("connection reset")
            super().upload(rel, fd)
    flaky = PayloadThenFail()
    flaky.files = ibox.offbox.files
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups(offbox=flaky))
    assert "connection reset" in state["sync_error"]
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    assert state["sync_error"] is None and state["errors"] == []
    assert _signed(ibox, "shop/journal/latest.jsonl.json").record["last_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]


def test_mismatched_extra_copies_keep_only_the_first_and_the_newest(ibox):
    tick(ibox.backups())
    del ibox.offbox.files["shop/journal/latest.jsonl.json"]             # off-box latest gone: every ship mismatches
    for _ in range(4):
        _advance(ibox)
    own = sorted(k for k in ibox.offbox.files if k.startswith("shop/journal/journal-") and k.endswith(".age"))
    assert len(own) == 2


def test_broken_copies_keep_only_the_first_and_the_newest_off_box(ibox):
    for _ in range(3):
        ibox.fake.add_user("shop")
    tick(ibox.backups())
    for _ in range(4):
        ibox.fake.tamper["shop"] = [dict(x) for x in ibox.fake.realms["shop"].journal[:-2]]
        _advance(ibox, minutes=5)
    unverified = [r["file"] for r in ibox.store.journal_records("shop") if r["role"] == "unverified"]
    off = sorted(k.rsplit("/", 1)[1].removesuffix(".age") for k in ibox.offbox.files
                 if k.startswith("shop/journal/journal-") and k.endswith(".age"))
    assert len(unverified) == 2 and off == sorted(unverified)


# ---- deletes ---------------------------------------------------------------------

class NoDeletes(FakeOffbox):
    """An append-only credential: copies work, deletes are refused."""

    def delete(self, rel):
        raise OffboxError("AccessDenied: object lock")


def test_a_refused_delete_is_a_warning_and_never_holds_a_copy_back(ibox):
    from boxmunge.identity.backup_retention import DAILY_KEEP
    locked = NoDeletes()
    locked.files = ibox.offbox.files
    for _ in range(DAILY_KEEP + 1):
        state, _ = tick(ibox.backups(offbox=locked))
        ibox.later(hours=24, seconds=1)
    assert state["sync_error"] is None and state["errors"] == []
    assert any("object lock" in w and "delete rights" in w for w in state["sync_warnings"])
    assert any(s.startswith("delete ") for s in state["unshipped"])
    newest = ibox.store.snapshot_records("shop")[-1]["file"]
    assert f"shop/snapshots/{newest}.age" in ibox.offbox.files          # the copy still went
    state, _ = tick(ibox.backups())                                      # deletes allowed again: retried
    assert state["sync_warnings"] == [] and not any(s.startswith("delete ") for s in state["unshipped"])


# ---- re-baselining -----------------------------------------------------------------

def test_a_rebuilt_box_errors_naming_offbox_adopt_then_adopting_clears_it(ibox):
    tick(ibox.backups())
    ibox.store.root.remove_name("state.json")                            # the record of what it wrote is gone
    state = _advance(ibox)
    assert "sudo boxmunge-server identity offbox-adopt shop" in _messages(state)
    seen = []
    with pytest.raises(AdoptRefused, match="Nothing was adopted"):
        adopt(ibox.store, ibox.offbox, ibox.sealer, "shop", lambda p: "nope", seen.append)
    lines, _ = adopt(ibox.store, ibox.offbox, ibox.sealer, "shop", lambda p: "shop", seen.append)
    assert any("Adopted the off-box shop journal copy" in t for t in lines)
    assert any("journal head: off-box entry" in t for t in seen)
    state = _advance(ibox)
    assert state["errors"] == []
    assert _signed(ibox, "shop/journal/latest.jsonl.json").record["last_seq"] == ibox.fake.realms["shop"].journal[-1]["seq"]


def test_adopt_refuses_without_off_box_records(ibox):
    with pytest.raises(AdoptRefused, match="holds no journal head"):
        adopt(ibox.store, ibox.offbox, ibox.sealer, "shop", lambda p: "shop", lambda t: None)


def test_survey_checks_the_journal_payload_against_its_signed_record(ibox):
    tick(ibox.backups())
    ibox.offbox.files[f"{INSTANCE}/journal/latest.jsonl.age"] += b"x"
    with pytest.raises(SealRefused, match="isn't the one its signed record names"):
        survey(ibox.store, ibox.offbox, ibox.sealer, "shop")


# ---- the tick ------------------------------------------------------------------------

def test_a_system_container_failure_is_recorded_for_health(ibox):
    from boxmunge.system_container import SystemContainerError

    class Down:
        def encrypt(self, in_fd, out_fd):
            raise SystemContainerError("the system container is not running")
    ibox.store.cipher = Down()
    state, _ = tick(ibox.backups())
    assert any("system container is not running" in f["message"] for f in state["failures"])
    assert read_state(ibox.store)["failures"] == state["failures"]


def test_the_tick_skips_while_a_restore_holds_the_lock(ibox):
    with ibox.store.lock(0, "identity restore"):
        state, lines = tick(ibox.backups())
    assert state is None and lines[0].startswith("Skipped:")
    assert "export.snapshot" not in [op for op, _ in ibox.fake.calls]


def test_a_lone_payload_is_pruned_after_the_grace_period(ibox):
    tick(ibox.backups())
    where = ibox.store.snapshots("shop")
    [record] = ibox.store.snapshot_records("shop")
    where.remove_name(record["file"] + ".json")                          # a crash between payload and record
    assert ibox.backups().prune() == []
    old = (ibox.fake.clock - LONE_PAYLOAD_GRACE).timestamp() - 1
    os.utime(where.path / (record["file"] + ".age"), (old, old))
    assert ibox.backups().prune() == [f"shop/snapshots/{record['file']}.age (no record)"]
    assert not where.has(record["file"] + ".age")


def test_a_run_that_cannot_start_is_recorded_for_health(ibox):
    from boxmunge.identity.journal_ship import record_failure
    tick(ibox.backups())
    record_failure(ibox.store, "boxmunge.yml can't be read")
    state = read_state(ibox.store)
    assert state["failures"] == [{"realm": None, "message": "boxmunge.yml can't be read"}]
    assert state["offbox_latest"]                                         # the rest of the record is kept


# ---- signing scope, both ways ----------------------------------------------------------

def test_a_project_sidecar_never_unseals_as_an_identity_record(ibox):
    import hashlib
    import json as _json

    from boxmunge import backup_signing as bs
    from boxmunge import backup_signing_key as bk
    body = _json.dumps({"rel": "shop/head.json", "record": ibox.store.head("shop") if ibox.store.head("shop") else {},
                        "payload": None}, sort_keys=True, separators=(",", ":"))
    key, record = bk.load_signer(ibox.paths)
    stmt = bs.Statement(v=1, scope=bs.project_scope("shop"), name="head.json",
                        sha256=hashlib.sha256(body.encode()).hexdigest(), size=len(body), box=record.box,
                        created="2026-12-20T10:00:00Z", adopted=False, signed_at="2026-12-20T10:00:00Z")
    sidecar = bs.encode_sidecar(bs.canonical(stmt), key, bs.sign(ibox.paths.backup_signing_key, stmt))
    raw = _json.dumps({"v": 1, "body": body, "sidecar": sidecar.decode()}).encode()
    with pytest.raises(SealRefused, match="signed for another object"):
        ibox.sealer.unseal(raw, "shop/head.json")


def test_an_identity_record_never_verifies_as_a_project_snapshot(ibox):
    import json as _json

    from boxmunge import backup_signing as bs
    from boxmunge import backup_signing_key as bk
    from boxmunge.snapshot_trust import SnapshotRefused, _match
    tick(ibox.backups())
    sidecar = bs.parse_sidecar(_json.loads(ibox.offbox.files["shop/head.json"])["sidecar"].encode())
    stmt = bs.verify(sidecar, bk.trusted_keys(ibox.paths, []))
    assert stmt.scope == bs.IDENTITY_SCOPE
    with pytest.raises(SnapshotRefused) as refused:
        _match(stmt, "shop", "head.json", stmt.size, sidecar.key, bk.read_record(ibox.paths))
    assert refused.value.reason == "wrong-scope"


# ---- survey, locking and the skip record -------------------------------------------------

def test_a_bad_snapshot_record_is_skipped_with_a_warning_but_a_bad_head_stops_the_survey(ibox):
    tick(ibox.backups())
    shutil.rmtree(ibox.store.root.path / "shop" / "snapshots")             # a rebuilt box
    [name] = [k for k in ibox.offbox.files if k.startswith("shop/snapshots/") and k.endswith(".json")]
    good = ibox.offbox.files[name]
    ibox.offbox.files["shop/snapshots/planted.json"] = b"{}"
    view = survey(ibox.store, ibox.offbox, ibox.sealer, "shop")
    assert len(view.snapshots) == 1 and "planted.json" in view.warnings[0]
    ibox.offbox.files["shop/head.json"] = good
    with pytest.raises(SealRefused):
        survey(ibox.store, ibox.offbox, ibox.sealer, "shop")


def test_a_skipped_tick_is_recorded_until_one_runs(ibox):
    tick(ibox.backups())
    with ibox.store.lock(0, "identity restore"):
        tick(ibox.backups())
        ibox.later(minutes=5)
        tick(ibox.backups())
    since = read_state(ibox.store)["skipped_since"]
    assert since == "2026-12-20T10:00:00Z"                                  # the first skip, kept
    tick(ibox.backups())
    assert read_state(ibox.store)["skipped_since"] is None


def test_adopt_asks_before_it_takes_the_lock_and_refuses_a_change_meanwhile(ibox):
    tick(ibox.backups())
    ibox.store.root.remove_name("state.json")

    def ask(prompt):
        with ibox.store.lock(0, "a tick"):                                  # not held while asking
            pass
        return "shop"
    assert adopt(ibox.store, ibox.offbox, ibox.sealer, "shop", ask, lambda t: None)[0]

    def ask_and_change(prompt):
        ibox.offbox.files["shop/head.json"] = Sealer(ibox.paths).seal(
            "shop/head.json", {**ibox.store.head("shop"), "seq": 77, "hash": "d" * 64}, None)
        return "shop"
    with pytest.raises(AdoptRefused, match="changed while you were confirming"):
        adopt(ibox.store, ibox.offbox, ibox.sealer, "shop", ask_and_change, lambda t: None)
