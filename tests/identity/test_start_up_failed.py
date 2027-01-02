# SPDX-License-Identifier: Apache-2.0
"""A realm the identity service set aside at start-up, and the store warnings of contract 2.8:
what health, the status views, the snapshots and an image switch make of them."""
from __future__ import annotations

import pytest

from boxmunge.commands.identity_render import state_note
from boxmunge.health_checks import identity as check
from boxmunge.health_checks.identity_witness import Look
from boxmunge.identity import export_snapshot, host_paths
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal
from boxmunge.identity.backup_state import CollectError
from boxmunge.identity.backup_store import AgeCipher, Store
from boxmunge.identity.finalise_record import mark_placed
from boxmunge.identity.host_setup import Mapped
from boxmunge.identity.image_switch import realm_lines
from boxmunge.identity.pre_upgrade import pre_upgrade
from tests.identity.backup_box import IdentityBox
from tests.identity.health_fakes import install
from tests.identity.test_identity_root_check import corrupt_health, make_box, run
from tests.identity.test_reconcile import manifest

FRESH = "2026-12-20T09:58:00Z"
RETRY = "sudo boxmunge-server identity retry-start-up"


@pytest.fixture
def box(tmp_path, monkeypatch):
    install(monkeypatch, check, FRESH)
    return make_box(tmp_path)


@pytest.fixture
def two(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    box.deploy("forum", manifest("forum"))
    return box


def warned(fake, *warnings: dict, state: str | None = None, instance=()) -> None:
    def change(result):
        result["realms"][0]["warnings"] = [*warnings]
        result["warnings"] = [*instance]
        if state:
            result["realms"][0]["state"] = state
        return result
    fake.corrupt["health"] = change


def test_health_names_the_realm_and_the_way_out_as_a_warning(box):
    box[1].set_state("community", "start_up_failed")
    got = run(*box)
    assert got.status == "warn", got.detail
    assert "Realm community is set aside" in got.detail and "at step migrate" in got.detail
    assert RETRY in got.detail and "restore community" in got.detail and "exit code 137" in got.detail


@pytest.mark.parametrize("code, words", [
    ("store_near_export_limit", "close to 4 GiB"), ("store_export_slow", "took long"),
    ("store_unreadable", "can't read realm community's data file")])
def test_store_warnings_are_warnings(box, code, words):
    warned(box[1], {"code": code, "message": "It is so."})
    got = run(*box)
    assert got.status == "warn" and words in got.detail and "It is so." in got.detail, got.detail


def test_a_store_not_read_in_time_is_no_alert(box, monkeypatch):
    warned(box[1], {"code": "store_not_read_in_time", "message": "Later."}, state="starting")
    first = run(*box)
    monkeypatch.setattr(check, "_earlier_pending", lambda paths, now: first.detail)
    warned(box[1], {"code": "store_not_read_in_time", "message": "Later."}, state="starting")
    for got in (first, run(*box)):  # not even when it lasts
        assert got.status == "ok", got.detail


def test_an_unreadable_store_is_reported_once(box):
    warned(box[1], {"code": "store_unreadable", "message": "EIO."}, state="starting")
    got = run(*box)
    assert got.status == "warn" and got.detail.count("community") >= 1 and got.detail.count("Fix:") == 1, got.detail


@pytest.mark.parametrize("mapped", [Mapped(1048576), None])
def test_the_run_directory_warning_names_the_fix_with_the_hosts_numbers(box, monkeypatch, mapped):
    monkeypatch.setattr(check, "_witness", lambda paths, live: Look(mapped=mapped))
    warned(box[1], instance=[{"code": "admin_run_dir_refused", "message": "Mode 0755."}])
    got = run(*box)
    assert got.status == "warn" and "systemctl restart boxmunge-idp.service" in got.detail
    assert ("install -d -o 1112679 -g 1112679 -m 0700 /run/boxmunge-idp/admin" in got.detail) == (mapped is not None)
    assert "64103" not in got.detail


def test_a_realm_that_is_gone_is_named_by_its_id(box):
    rid = box[1].realms["community"].realm_id
    warned(box[1], instance=[{"code": "realm_start_up_failed", "message": "Step purge.", "realm_id": rid}])
    got = run(*box)
    assert got.status == "warn" and rid in got.detail and RETRY in got.detail


def _restoring(box, realm):
    host_paths.identity_root(box[0]).mkdir(mode=0o700, exist_ok=True)
    mark_placed(Store(box[0], AgeCipher(box[0])), realm, print)


def test_an_unfinished_restore_names_the_realm_and_the_command(box):
    _restoring(box, "community")
    box[1].set_state("community", "awaiting_finalise")
    warned(box[1], {"code": "intent_open", "message": "restore.finalise is open."})
    got = run(*box)
    assert got.status == "warn" and "Realm community is awaiting finalise" in got.detail
    assert "nothing finishes it by itself" in got.detail and "restore.finalise is open." in got.detail
    assert "identity restore community <snapshot>" in got.detail


def test_a_finalise_stopped_between_its_keys_is_the_same_warning(box):
    _restoring(box, "community")
    box[1].set_state("community", "awaiting_finalise")
    corrupt_health(box[1], keys_consistent=False)
    got = run(*box)
    assert got.status == "warn" and "signing keys" not in got.detail, got.detail


@pytest.mark.parametrize("restoring, state, more", [
    (None, "awaiting_finalise", {}), ("another", "awaiting_finalise", {}),       # damaged data, say
    ("community", "store_too_new", {}), ("community", "ready", {"keys_consistent": False}),
    ("community", "awaiting_finalise", {"journal_head_ok": False})])
def test_every_other_fault_of_a_realm_stays_an_error(box, restoring, state, more):
    if restoring:
        _restoring(box, restoring)
    box[1].set_state("community", state)
    corrupt_health(box[1], **more)
    got = run(*box)
    assert got.status == "error", got.detail


def test_a_restore_that_left_its_file_behind_is_named_though_the_realm_serves(box):
    assert run(*box).status == "ok"
    _restoring(box, "community")
    got, file = run(*box), host_paths.identity_root(box[0]) / "backups" / "finalise-community.json"
    assert got.status == "warn" and "Realm community serves sign-ins, but its last restore did not record" in got.detail
    # The safe steps first; the restore, which loses data again, last.
    steps = ["wait for it", "identity reconcile community", "sign in to each member app",
             "identity rotate-secret <project> and the redeploy", f"rm {file}", "run the restore again"]
    assert [got.detail.index(s) for s in steps] == sorted(got.detail.index(s) for s in steps), got.detail


def test_an_open_operation_after_a_restore_keeps_the_safe_steps_first(box):
    """It may be an interrupted deploy, which finishes by itself, or the restore's, which doesn't:
    the warning doesn't say which, so the restore stays the last step."""
    _restoring(box, "community")
    warned(box[1], {"code": "intent_open", "message": "An interrupted operation is being resumed."})
    got = run(*box)
    steps = ["identity reconcile community", "still refused after ten minutes", "run the restore again", "once more if"]
    assert got.status == "warn"
    assert [got.detail.index(s) for s in steps] == sorted(got.detail.index(s) for s in steps), got.detail


@pytest.mark.parametrize("state, status", [("ready", "ok"), ("awaiting_finalise", "error")])
def test_a_backups_directory_that_cannot_be_read_hides_no_realm(box, state, status):
    _restoring(box, "community")
    box[1].set_state("community", state)
    (host_paths.identity_root(box[0]) / "backups").chmod(0o755)
    got = run(*box)
    assert "Could not tell whether a restore is unfinished (" in got.detail and "community (" in got.detail
    assert got.status == status, got.detail


def test_the_owner_views_say_what_it_means(box):
    note = state_note("shop", "start_up_failed")
    assert RETRY in note and "data is kept" in note
    box[1].set_state("community", "start_up_failed")
    assert any(RETRY in line for lines in realm_lines(AdminClient(box[1]).call("health", {})) for line in lines)


def test_a_set_aside_realm_stops_a_switch(two):
    two.fake.set_state("shop", "start_up_failed")
    with pytest.raises(CollectError, match="shop.*start_up_failed.*nothing was switched"):
        pre_upgrade(two.backups(), "sha256:" + "d" * 64)


def test_the_starting_reason_is_accepted(box):
    client = AdminClient(box[1])
    box[1].set_state("community", "starting")
    assert client.call("realm.status", {"realm": "community"})["starting_reason"] == "store_not_read_in_time"


def test_a_ready_realm_answers_with_a_null_starting_reason(box):
    """The service always sends the field; only a realm that is starting has a reason."""
    client = AdminClient(box[1])
    status = client.call("realm.status", {"realm": "community"})
    assert status["state"] == "ready" and status["starting_reason"] is None
    assert [row["starting_reason"] for row in client.call("realm.list", {})["realms"]] == [None]


def test_an_answer_without_a_starting_reason_is_accepted(box):
    """Services before contract 2.8 do not send it."""
    box[1].corrupt["realm.status"] = lambda r: {k: v for k, v in r.items() if k != "starting_reason"}
    assert "starting_reason" not in AdminClient(box[1]).call("realm.status", {"realm": "community"})


class Refusing:
    def __init__(self, *codes):
        self.codes, self.calls = list(codes), 0

    def call(self, op, args):
        self.calls += 1
        if self.codes:
            raise IdentityRefusal(op, self.codes.pop(0), "/args/realm", "No.", "Do.")
        return {"file": "x"}


@pytest.fixture
def slept(monkeypatch):
    slept = []
    monkeypatch.setattr(export_snapshot, "sleep", slept.append)
    return slept


def test_a_settling_store_is_tried_again(slept):
    assert export_snapshot.take(Refusing(*["store_settling"] * 3), "shop") == {"file": "x"}
    assert slept == [10.0] * 3


def test_a_store_that_never_settles_is_given_up(slept):
    idp = Refusing(*["store_settling"] * 9)
    with pytest.raises(export_snapshot.ExportRefused, match="still being written to after 4 tries"):
        export_snapshot.take(idp, "shop")
    assert idp.calls == 4


@pytest.mark.parametrize("code, words", [("store_too_large", "over 4 GiB.*whole identity data volume"),
                                         ("export_too_slow", "too slow or too busy")])
def test_what_another_try_cannot_fix_is_not_tried_again(slept, code, words):
    idp = Refusing(code)
    with pytest.raises(export_snapshot.ExportRefused, match=words):
        export_snapshot.take(idp, "shop")
    assert idp.calls == 1 and slept == []


def test_other_refusals_pass_as_they_are(slept):
    with pytest.raises(IdentityRefusal) as exc:
        export_snapshot.take(Refusing("conflict"), "shop")
    assert exc.value.code == "conflict" and slept == []


def test_a_realm_too_large_stops_the_switch_with_the_way_on(two):
    two.fake.refuse_next["export.snapshot"] = ("store_too_large", "/args/realm", "Too large.", "Back up the volume.")
    with pytest.raises(CollectError) as exc:
        pre_upgrade(two.backups(), "sha256:" + "d" * 64)
    assert "over 4 GiB" in str(exc.value) and "nothing was switched" in str(exc.value)
    assert "present image" in str(exc.value)
