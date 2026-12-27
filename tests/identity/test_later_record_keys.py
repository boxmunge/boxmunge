# SPDX-License-Identifier: Apache-2.0
"""A later release may add keys to root's identity records, and the box may go back: this
release reads those records, still checks every key it knows, and keeps the others."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from boxmunge.identity import (auth_host_list, gate_probe, host_paths, image_check, maintenance, realms,
                               seccomp_record, service, signin_alert, signin_record)
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.backup_state import STATE, empty_state
from boxmunge.identity.backup_store import INSTANCE, check_record
from boxmunge.identity.journal_ship import SKIPPED, tick
from boxmunge.identity.offbox_seal import SealRefused
from boxmunge.identity.reconcile import reconcile
from boxmunge.identity.root_dir import RootDirError
from boxmunge.identity.seccomp import ROLES, SeccompError, host_file
from boxmunge.identity.switch_records import SWITCHES, finish_switch, read_switches, record_switch
from boxmunge.paths import BoxPaths
from boxmunge.state import StateError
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


# Root's other identity records, in config/ and the identity service's own folder.

A, B, C = ("sha256:" + c * 64 for c in "abc")
REFUSED = (realms.RealmsFileError, StateError, SeccompError, image_check.ImageRefused)


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.config.mkdir(parents=True)
    host_paths.identity_root(paths).mkdir(parents=True)
    return paths


def _save_realms(paths, host="auth.example.com"):
    data = realms.empty()
    entry = realms.new_entry("rlm_01jf00000000000000000000aa", host, 3)
    entry["members"]["shop"] = realms.new_member("cl_01jf00000000000000000000aa", None)
    entry["intent"] = {"op": "join", "project": "shop", "block_digest": "d", "started": "s", "release": "r",
                       "created_clients": []}
    data["realms"]["shop"] = entry
    realms.save(paths, data)
    return realms.realms_path(paths)


def _set(doc, where, value) -> None:
    for step in where[:-1]:
        doc = doc[step]
    doc[where[-1]] = value


def _refused_without_each_key(path, read, where=()) -> None:
    """Every key of the mapping at `where`, except the later ones, is needed."""
    whole = path.read_text()
    part = json.loads(whole)
    for step in where:
        part = part[step]
    for key in set(part) - {"later"}:
        doc = json.loads(whole)
        inner = doc
        for step in where:
            inner = inner[step]
        del inner[key]
        path.write_text(json.dumps(doc))
        with pytest.raises(REFUSED):
            read()
    path.write_text(whole)


def _refused_with(path, read, where, value) -> None:
    whole = path.read_text()
    doc = json.loads(whole)
    _set(doc, where, value)
    path.write_text(json.dumps(doc))
    with pytest.raises(REFUSED):
        read()
    path.write_text(whole)


REALM = ("realms", "shop")
REALM_PARTS = [(), REALM, (*REALM, "members", "shop"), (*REALM, "intent")]


def test_the_realms_file_keeps_later_keys_at_every_level(box):
    path = _save_realms(box)
    doc = _read(path)
    for part in REALM_PARTS:
        _set(doc, (*part, "later"), 1)
    path.write_text(json.dumps(doc))
    assert realms.load(box) == doc
    for part in REALM_PARTS:
        _refused_without_each_key(path, lambda: realms.load(box), part)
    for where, value in [(("schema_version",), 2), ((*REALM, "state"), "paused"),
                         ((*REALM, "members", "shop", "state"), "paused"), ((*REALM, "intent", "op"), "rename")]:
        _refused_with(path, lambda: realms.load(box), where, value)
    entry = realms.load(box)["realms"]["shop"]
    entry["revision"] = 4
    realms.save_realm(box, "shop", entry)
    realms.save_realm(box, "blog", realms.new_entry("rlm_01jf00000000000000000000bb", "id.example.com", 1))
    kept = _read(path)
    assert kept["later"] == 1 and kept["realms"]["shop"] == {**doc["realms"]["shop"], "revision": 4}


def test_a_realm_rebuilt_from_the_service_keeps_later_keys(ibox):
    path = realms.realms_path(ibox.paths)
    doc = _read(path)
    parts = [(), REALM, (*REALM, "members", "shop")]
    for part in parts:
        _set(doc, (*part, "later"), 1)
    path.write_text(json.dumps(doc))
    reconcile(ibox.paths, AdminClient(ibox.fake), "shop")
    assert _read(path) == doc
    # Another realm under the same name is not what the later keys described.
    other = realms.new_entry("rlm_01jf00000000000000000000zz", "auth.example.com", 1)
    realms.save_realm(ibox.paths, "shop", other)
    assert _read(path)["realms"]["shop"] == other and _read(path)["later"] == 1


def test_a_members_later_keys_stay_only_with_the_same_client(ibox):
    path = realms.realms_path(ibox.paths)
    doc = _read(path)
    _set(doc, (*REALM, "members", "shop", "later"), 1)
    path.write_text(json.dumps(doc))
    for client, kept in [(doc["realms"]["shop"]["members"]["shop"]["client_id"], True), ("another", False)]:
        entry = json.loads(json.dumps(doc["realms"]["shop"]))
        del entry["members"]["shop"]["later"]
        entry["members"]["shop"]["client_id"] = client
        data = json.loads(json.dumps(doc))
        realms.put_entry(data, "shop", entry)
        assert ("later" in data["realms"]["shop"]["members"]["shop"]) is kept


def test_the_auth_host_list_is_left_alone_until_its_hosts_change(box):
    _save_realms(box)
    path = auth_host_list.path(box)
    _add(path)
    assert auth_host_list.read(box) == {"auth.example.com": "shop"}
    _refused_without_each_key(path, lambda: auth_host_list.read(box))
    _refused_with(path, lambda: auth_host_list.read(box), ("schema_version",), 2)
    before = path.read_bytes()
    _save_realms(box)
    assert path.read_bytes() == before
    _save_realms(box, "id.example.com")      # another list: what was said about the old one goes
    assert _read(path) == {"schema_version": 1, "auth_hosts": {"id.example.com": "shop"}}


@pytest.mark.parametrize("body", ["{", "[]", '{"schema_version": 2, "auth_hosts": {"auth.example.com": "shop"}}'])
def test_an_auth_host_list_this_release_cannot_read_is_written_again(box, body):
    _save_realms(box)
    auth_host_list.path(box).write_text(body)
    _save_realms(box)
    assert auth_host_list.read(box) == {"auth.example.com": "shop"}


def test_the_gate_probes_record_is_read_with_later_keys(box):
    gate_probe.record(box, A, [])
    path = gate_probe.state_path(box)
    _add(path)
    assert gate_probe.last_result(box)["ok"] is True
    _refused_without_each_key(path, lambda: gate_probe.last_result(box))
    for key, value in [("ok", "yes"), ("digest", None), ("problems", {}), ("problems", [1]), ("at", 5),
                       ("failed_check", 5)]:
        _refused_with(path, lambda: gate_probe.last_result(box), (key,), value)
    gate_probe.record(box, A, [])      # each probe is a new result
    assert "later" not in _read(path)


def _profiles(paths, content=b"{}"):
    root = host_paths.identity_root(paths)
    for role in ROLES:
        host_file(root, role, content).write_bytes(content)
    return {role: content for role in ROLES}


def test_the_seccomp_record_keeps_later_keys(box):
    profiles = _profiles(box)
    path = host_paths.identity_root(box) / seccomp_record.RECORD
    seccomp_record.remember(box, A, profiles)
    doc = _read(path)
    path.write_text(json.dumps({**LATER, A: {**doc[A], "later": 1}}))
    assert seccomp_record.recall(box, A) == profiles
    _refused_without_each_key(path, lambda: seccomp_record.recall(box, A), (A,))
    seccomp_record.remember(box, A, profiles)            # the same files: still the same entry
    assert _read(path) == {**LATER, A: {**doc[A], "later": 1}}
    seccomp_record.remember(box, B, profiles)            # a later key is not an image, so it evicts none
    assert set(_read(path)) == {"later", A, B}
    seccomp_record.remember(box, C, profiles)
    assert set(_read(path)) == {"later", B, C}
    path.write_text(json.dumps({A: {**doc[A], "later": 1}}))
    seccomp_record.remember(box, A, _profiles(box, b"[]"))   # other files: a new entry
    assert "later" not in _read(path)[A]


def test_a_rehearsal_builds_seccomp_entry_is_evicted_like_any_other(box):
    """It runs by image ID, which is a sha256 digest too, so its entry counts as an image's."""
    path = host_paths.identity_root(box) / seccomp_record.RECORD
    path.write_text(json.dumps({"later": {}}))
    for digest in (A, B, C):
        local = image_check.Verified(digest, "0.1.0", True)
        seccomp_record.remember(box, service._digest_of(local.reference), {})
    assert set(_read(path)) == {"later", B, C}


def test_a_seccomp_entry_with_only_later_keys_is_not_dockers_default(box):
    seccomp_record.remember(box, A, {})
    path = host_paths.identity_root(box) / seccomp_record.RECORD
    _add(path, {A: {"later": 1}})
    with pytest.raises(SeccompError, match="not one file per role"):
        seccomp_record.recall(box, A)


def test_the_checked_images_record_keeps_later_keys(box):
    a, b = (image_check.Verified(d, "0.1.0", False) for d in (A, B))
    image_check._record(box, a)
    path = host_paths.service_state_file(box)
    doc = {**_read(path), **LATER}
    doc["verified"][0]["later"] = 1
    path.write_text(json.dumps(doc))
    assert image_check.read_verified(box) == [a]
    _refused_without_each_key(path, lambda: image_check.read_verified(box))
    _refused_without_each_key(path, lambda: image_check.read_verified(box), ("verified", 0))
    for key, value in [("digest", 1), ("version", None), ("local_build", "no"), ("verified_at", 0)]:
        _refused_with(path, lambda: image_check.read_verified(box), ("verified", 0, key), value)
    image_check._record(box, b)
    got = _read(path)
    assert got["later"] == LATER["later"] and got["verified"][0] == doc["verified"][0]
    image_check._record(box, a)          # checked again: a new result
    assert [(r["digest"], "later" in r) for r in _read(path)["verified"]] == [(B, False), (A, False)]


def test_a_left_stopped_marker_with_a_later_key_keeps_the_service_stopped(box):
    """It may name a kind of pause this release doesn't know, so it is not read around."""
    box.upgrade_root.mkdir(parents=True, exist_ok=True)
    maintenance.mark_left_stopped(box, "switch", "why", "fix")
    path = maintenance.marker_path(box)
    assert maintenance.left_stopped(box)["by"] == "switch"
    _add(path)
    with pytest.raises(StateError, match="stays stopped"):
        maintenance.left_stopped(box)
    with pytest.raises(StateError, match="stays stopped"):
        maintenance.clear_left_stopped(box, "switch")
    assert path.exists()


def test_an_off_box_envelope_with_a_later_key_is_refused(ibox):
    """The envelope has its own version; it is the record inside that carries later keys."""
    rel = "shop/head.json"
    raw = ibox.offbox.files[rel]
    assert ibox.sealer.unseal(raw, rel).record["realm"] == "shop"
    with pytest.raises(SealRefused, match="not a signed record this release reads"):
        ibox.sealer.unseal(json.dumps({**json.loads(raw), **LATER}).encode(), rel)


def test_the_sign_in_alert_record_keeps_later_keys(box):
    box.upgrade_root.mkdir(parents=True)
    box.upgrade_root.chmod(0o700)
    _save_realms(box)
    path = box.upgrade_root / signin_record.RECORD
    entry = {"looks": 0, "since": "2026-12-27T03:00:00Z", "looked_at": "2026-12-27T03:00:00Z", "alerted_at": None, "later": 1}
    path.write_text(json.dumps({"outages": {"realm:shop": entry}, "later": 2}))
    idp = type("Idp", (), {"call": lambda self, op, args: {"warnings": [], "realms": [{"realm": "shop", "state": "store_too_new"}]}})()
    signin_alert.tick(box, now=datetime(2026, 12, 27, 3, 5, tzinfo=timezone.utc), client=idp,
                      systemctl=lambda *a: type("R", (), {"returncode": 0})(),
                      statuses=lambda: dict.fromkeys(host_paths.CONTAINERS, "running"))
    kept = json.loads(path.read_text())
    assert kept["later"] == 2 and kept["outages"]["realm:shop"]["later"] == 1
    assert kept["outages"]["realm:shop"]["looks"] == 1
