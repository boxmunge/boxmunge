# SPDX-License-Identifier: Apache-2.0
"""`identity restore` with an off-box store: newer heads, signatures, re-baselining, placing safely."""
from __future__ import annotations

import os

import pytest

from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import auth_host_list, host_paths, maintenance
from boxmunge.identity.backup_store import _JOURNAL_KEYS, _check
from boxmunge.identity.idp_runtime import HostRuntime, PlaceError
from boxmunge.identity.journal_ship import read_state, tick
from boxmunge.identity.offbox_seal import SealRefused
from boxmunge.identity.project_restore import realm_lines
from boxmunge.identity.root_dir import RootDir, RootDirError
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _finalise_args, _rebuilt, _snapshot
from tests.identity.test_reconcile import manifest


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    from tests.identity.backup_box import IdentityBox
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    return box


def _rolled_back(ibox, *, offbox_journal: bool):
    """Snapshot at head N, two more users shipped (N+2), then the box rolled back to N: its
    journal, head and own journal copy. `offbox_journal=False` also loses the off-box copy."""
    snap = _snapshot(ibox)
    old_head = ibox.store.head("shop")
    where = ibox.store.journals("shop")
    [older] = [r for r in ibox.store.journal_records("shop") if r["role"] == "latest"]
    saved = {n: (where.path / n).read_bytes() for n in (older["file"] + ".age", older["file"] + ".json")}
    for _ in range(2):
        ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    tick(ibox.backups())
    ibox.store.set_head(old_head)
    for r in ibox.store.journal_records("shop"):
        ibox.store.remove(where, r["file"])
    for name, body in saved.items():
        where.write(name, body)
    ibox.fake.realms["shop"].journal = ibox.fake.realms["shop"].journal[:old_head["seq"]]
    if not offbox_journal:
        for rel in [k for k in ibox.offbox.files if k.startswith("shop/journal/")]:
            del ibox.offbox.files[rel]
    return snap, old_head


def test_a_rolled_back_box_places_the_newer_off_box_journal_that_extends_its_own(ibox):
    snap, old_head = _rolled_back(ibox, offbox_journal=True)
    realm_id = ibox.fake.realms["shop"].realm_id
    off = ibox.sealer.unseal(ibox.offbox.files["shop/head.json"], "shop/head.json").record
    run = Run(ibox)
    assert run("shop", snap, "--yes") == 0
    assert f"place_journal {realm_id}.jsonl" in run.runtime.calls and "which extends it" in run.text()
    [args] = _finalise_args(ibox)
    assert args["expected_journal_head"] == {"seq": off["seq"], "hash": off["hash"]}
    assert "accept_journal_gap" not in args and ibox.fake.realms["shop"].state == "ready"


def test_a_rolled_back_box_without_an_extending_copy_is_checked_against_the_off_box_head(ibox):
    snap, old_head = _rolled_back(ibox, offbox_journal=False)
    off = ibox.sealer.unseal(ibox.offbox.files["shop/head.json"], "shop/head.json").record
    run = Run(ibox)
    with pytest.raises(Refused, match="--yes stops here"):
        run("shop", snap, "--yes")
    assert "is older than the off-box one" in run.text()
    assert _finalise_args(ibox)[0]["expected_journal_head"] == {"seq": off["seq"], "hash": off["hash"]}
    assert ibox.fake.realms["shop"].state == "awaiting_finalise"


def test_a_rolled_back_box_finalises_once_the_owner_types_the_realm(ibox):
    snap, old_head = _rolled_back(ibox, offbox_journal=False)
    run = Run(ibox, answers=["shop", "shop"])
    assert run("shop", snap) == 0
    retry = _finalise_args(ibox)[-1]
    assert "accept_journal_gap" not in retry             # a gap is asked about on its own
    assert retry["expected_journal_head"] == {"seq": old_head["seq"], "hash": old_head["hash"]}
    assert "can't be re-applied" in run.text() and ibox.fake.realms["shop"].state == "ready"


def test_a_restore_adopts_the_off_box_records_it_checked(ibox):
    snap = _snapshot(ibox)
    ibox.store.root.remove_name("state.json")                          # a rebuilt box's empty record
    assert Run(ibox)("shop", snap, "--yes") == 0
    state = read_state(ibox.store)
    off = ibox.sealer.unseal(ibox.offbox.files["shop/head.json"], "shop/head.json").record
    assert state["offbox_head"]["shop"] == {"seq": off["seq"], "hash": off["hash"]}
    assert set(state["offbox_latest"]) == {"shop", "_instance"} and state["uploaded"] == []
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    state, _ = tick(ibox.backups())
    assert state["errors"] == [], state["errors"]


def test_an_unsigned_off_box_head_stops_the_restore(ibox):
    snap = _snapshot(ibox)
    ibox.offbox.files["shop/head.json"] = b'{"realm": "shop", "seq": 1}'
    with pytest.raises(SealRefused, match="unsigned"):
        Run(ibox)("shop", snap, "--yes")
    assert _finalise_args(ibox) == []


def test_records_signed_by_an_unknown_key_need_its_fingerprint_typed(ibox):
    from boxmunge import backup_signing_key as bk
    from tests.snapshot_signing_helpers import key_of
    snap = _snapshot(ibox)
    old = key_of(ibox.paths.backup_signing_key).fingerprint
    bk.rotate(ibox.paths, distrust_old=True)
    run = Run(ibox)
    with pytest.raises(Refused, match="--yes stops here"):
        run("shop", snap, "--yes")
    assert "which this box doesn't trust" in run.text() and _finalise_args(ibox) == []
    assert old in run.text()
    with pytest.raises(Refused, match="wasn't accepted"):
        Run(ibox, answers=["shop"])("shop", snap)                          # the realm name isn't enough
    run = Run(ibox, answers=[old.removeprefix("SHA256:")[:8], "shop"])
    assert run("shop", snap) == 0
    assert run.asked[0].startswith(f"Type the first 8 characters of {old}")


def test_a_rebuilt_box_places_the_newer_off_box_journal(ibox):
    snap = _snapshot(ibox)
    realm_id = ibox.fake.realms["shop"].realm_id
    where = ibox.store.journals("shop")
    [older] = [r for r in ibox.store.journal_records("shop") if r["role"] == "latest"]
    saved = {n: (where.path / n).read_bytes() for n in (older["file"] + ".age", older["file"] + ".json")}
    ibox.fake.add_user("shop")
    ibox.later(minutes=5)
    tick(ibox.backups())
    for r in ibox.store.journal_records("shop"):                          # the box's own copy is the older one
        ibox.store.remove(where, r["file"])
    for name, body in saved.items():
        where.write(name, body)
    newest = ibox.sealer.unseal(ibox.offbox.files["shop/journal/latest.jsonl.json"], "shop/journal/latest.jsonl.json")
    assert newest.record["last_seq"] > older["last_seq"]
    runtime = _rebuilt(ibox, keep_journals=True)
    run = Run(ibox, runtime=runtime)
    assert run("shop", snap, "--yes") == 0
    assert "Fetched shop/journal/latest.jsonl from the off-box copy." in run.text()
    placed = runtime.placed_journals[f"{realm_id}.jsonl"]
    assert placed[newest.record["last_seq"] - 1]["hash"] == newest.record["last_hash"]


# ---- placing a snapshot ----------------------------------------------------------------

class FailingPlace(FakeRuntime):
    def __init__(self, fake, intact):
        super().__init__(fake)
        self.intact = intact

    def place_snapshot(self, realm_id, plain_fd, before_replace):
        self.calls.append("place_snapshot")
        if not self.intact:
            before_replace()
        raise PlaceError("disk full", intact=self.intact)


@pytest.mark.parametrize("intact", [True, False])
def test_a_failed_place_starts_the_service_only_if_the_old_store_is_intact(ibox, intact):
    snap = _snapshot(ibox)
    runtime = FailingPlace(ibox.fake, intact)
    with pytest.raises((PlaceError, Refused)) as raised:
        Run(ibox, runtime=runtime)("shop", snap, "--yes")
    if intact:
        assert runtime.calls == ["stop", "place_snapshot", "start"]
    else:
        assert runtime.calls == ["stop", "place_snapshot"] and "left stopped" in str(raised.value)
    assert (maintenance.left_stopped(ibox.paths) is None) == intact


class DownUntilStarted(FakeRuntime):
    """The containers are stopped (a failed place left them so) until start: the identity
    service answers nothing before then."""

    def __init__(self, fake, up=False):
        super().__init__(fake)
        self.up = up
        fake.before["health"] = fake.before["realm.status"] = self._answer

    def _answer(self, fake, args):
        if not self.up:
            raise AssertionError("the identity service was asked while it is stopped")

    def stop(self):
        super().stop()
        self.up = False

    def start(self):
        super().start()
        self.up = True


def test_a_rerun_restore_finishes_with_the_service_down_and_lets_the_heal_work_again(ibox, monkeypatch):
    """36: the marker's fix (run the restore again) must work while everything is stopped."""
    import subprocess
    from boxmunge.identity import idp_heal
    monkeypatch.setattr(idp_heal, "log_warning", lambda *a, **k: None)
    snap = _snapshot(ibox)
    with pytest.raises(Refused) as failed:
        Run(ibox, runtime=FailingPlace(ibox.fake, intact=False))("shop", snap, "--yes")
    marker = maintenance.left_stopped(ibox.paths)
    assert marker["realm"] == "shop" and isinstance(marker["store_schema"], int)
    assert marker["fix"].endswith(f"sudo boxmunge-server identity restore shop {snap}")
    assert marker["fix"] in str(failed.value) and "failed once replacing its store had begun" in marker["why"]
    runtime = DownUntilStarted(ibox.fake)
    run = Run(ibox, runtime=runtime)
    assert run("shop", snap, "--yes") == 0
    assert "Finishing the restore of realm shop that stopped half-way" in run.text()
    assert runtime.calls[:3] == ["stop", "place_snapshot", "start"]
    assert maintenance.left_stopped(ibox.paths) is None
    calls = []
    idp_heal.heal(ibox.paths, statuses=lambda: dict.fromkeys(host_paths.CONTAINERS, "exited"),
                  systemctl=lambda *a: calls.append(a) or subprocess.CompletedProcess(
                      a, 0, "active\n" if a[0] == "show" else "", ""))
    assert ("restart", "--no-block", host_paths.UNIT) in calls


def test_a_left_stopped_restore_of_one_realm_refuses_another(ibox):
    snap = _snapshot(ibox)
    with pytest.raises(Refused):
        Run(ibox, runtime=FailingPlace(ibox.fake, intact=False))("shop", snap, "--yes")
    with pytest.raises(Refused, match="A restore of realm shop stopped half-way"):
        Run(ibox, runtime=DownUntilStarted(ibox.fake))("blog", "x", "--yes")


def test_a_failed_place_keeps_the_heal_off_until_a_restore_succeeds(ibox, monkeypatch):
    """Root's tick must not start a half-placed store; the restore that finishes clears it."""
    import subprocess
    from boxmunge.identity import idp_heal
    monkeypatch.setattr(idp_heal, "log_warning", lambda *a, **k: None)
    snap = _snapshot(ibox)
    with pytest.raises(Refused):
        Run(ibox, runtime=FailingPlace(ibox.fake, intact=False))("shop", snap, "--yes")
    calls = []

    def ctl(*args):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "active\n" if args[0] == "show" else "", "")
    stopped = dict.fromkeys(host_paths.CONTAINERS, "exited")
    idp_heal.heal(ibox.paths, systemctl=ctl, statuses=lambda: stopped)
    assert calls == []
    assert Run(ibox)("shop", snap, "--yes") == 0
    assert maintenance.left_stopped(ibox.paths) is None
    idp_heal.heal(ibox.paths, systemctl=ctl, statuses=lambda: stopped)
    assert ("restart", "--no-block", host_paths.UNIT) in calls


def test_host_runtime_places_the_snapshot_without_the_old_side_files(ibox):
    stores = host_paths.realm_stores_dir(ibox.paths)
    for name, body in (("rlm_x.sqlite", b"old"), ("rlm_x.sqlite-wal", b"w"), ("rlm_x.sqlite-shm", b"s"),
                       ("rlm_x.sqlite-journal", b"j")):
        (stores / name).write_bytes(body)
    runtime = HostRuntime(ibox.paths)
    unreadable = os.open(stores / "rlm_x.sqlite-shm", os.O_WRONLY)
    with pytest.raises(PlaceError) as raised:                           # the copy fails: nothing touched
        runtime.place_snapshot("rlm_x", unreadable, lambda: None)
    os.close(unreadable)
    assert raised.value.intact and sorted(p.name for p in stores.iterdir()) == [
        "rlm_x.sqlite", "rlm_x.sqlite-journal", "rlm_x.sqlite-shm", "rlm_x.sqlite-wal"]
    (stores / "new").write_bytes(b"snapshot")
    src = os.open(stores / "new", os.O_RDONLY)
    try:
        runtime.place_snapshot("rlm_x", src, lambda: None)
    finally:
        os.close(src)
    assert (stores / "rlm_x.sqlite").read_bytes() == b"snapshot"
    assert sorted(p.name for p in stores.iterdir()) == ["new", "rlm_x.sqlite"]


def test_host_runtime_gives_the_snapshot_the_directory_s_owner_in_a_sticky_directory(ibox, monkeypatch):
    """The service opens a store only when its own user owns it (contract §2.3, §9.2)."""
    stores = host_paths.realm_stores_dir(ibox.paths)
    stores.chmod(0o3770)
    (stores / ".admin-work.0123456789abcdef").mkdir()                    # the service's own, left alone
    (stores / "rlm_x.sqlite").write_bytes(b"old")
    (stores / "rlm_x.sqlite-wal").write_bytes(b"w")
    owners, fchown = [], os.fchown
    monkeypatch.setattr(os, "fchown", lambda fd, *owner: (owners.append(owner), fchown(fd, *owner)))
    src = os.open(ibox.paths.root / "new", os.O_RDWR | os.O_CREAT, 0o600)
    os.write(src, b"snapshot")
    try:
        HostRuntime(ibox.paths).place_snapshot("rlm_x", src, lambda: None)
    finally:
        os.close(src)
    placed, there = (stores / "rlm_x.sqlite").stat(), stores.stat()
    assert (stores / "rlm_x.sqlite").read_bytes() == b"snapshot" and placed.st_mode & 0o7777 == 0o660
    assert owners == [(there.st_uid, there.st_gid)] and (placed.st_uid, placed.st_gid) == owners[0]
    assert sorted(p.name for p in stores.iterdir()) == [".admin-work.0123456789abcdef", "rlm_x.sqlite"]


# ---- names ------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "/", "a\0b"])
def test_root_dir_refuses_names_that_are_not_one_component(ibox, name):
    where = RootDir(ibox.store.root.base, "backups")
    with pytest.raises(RootDirError):
        where.open_read(name)
    with pytest.raises(RootDirError):
        where.child(name)


@pytest.mark.parametrize("file", ["../../etc/passwd", "latest.jsonl/..", "x.jsonl", "journal-instance-1.jsonl"])
def test_a_record_naming_a_file_boxmunge_never_writes_is_refused(file):
    record = {k: None for k in _JOURNAL_KEYS} | {"file": file, "realm": "shop"}
    with pytest.raises(RootDirError, match="not a name boxmunge writes"):
        _check(record, _JOURNAL_KEYS, "test record")


# ---- the project restore's line ---------------------------------------------------------

def test_project_restore_compares_the_realm_not_just_the_host(ibox):
    ibox.deploy("blog", manifest("blog", realm="zine"))                  # same auth host, another realm
    assert auth_host_list.read(ibox.paths) == {"auth.example.com": "shop"}
    [line] = realm_lines(ibox.paths, "blog")
    assert "its users are current" not in line and "identity restore zine" in line


def test_the_restore_asks_its_questions_before_it_takes_the_store_lock(ibox):
    snap = _snapshot(ibox)
    run = Run(ibox, answers=["shop"])
    asked = run._ask

    def ask(prompt):
        with ibox.store.lock(0, "a tick"):                                  # a tick could run meanwhile
            pass
        return asked(prompt)
    run.restore.ask = ask
    assert run("shop", snap) == 0
