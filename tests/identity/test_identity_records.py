# SPDX-License-Identifier: Apache-2.0
"""An operation in progress in a realm, and records the identity service can't read (contract
2.12): what health makes of them."""
from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from boxmunge.health_checks import identity as check
from boxmunge.health_checks import identity_witness as witness
from boxmunge.identity import host_paths
from boxmunge.identity.host_setup import Mapped
from tests.identity.health_fakes import install
from tests.identity.intent_messages import BAD, DENIED, OLD, RETIRE, WAITS, running, unreadable
from tests.identity.test_identity_root_check import make_box, run
from tests.identity.test_start_up_failed import _restoring, warned

@pytest.fixture
def box(tmp_path, monkeypatch):
    install(monkeypatch, check, "2026-12-20T09:58:00Z")
    return make_box(tmp_path)


def twice(box, monkeypatch):
    """Two health runs, the second one comparing with the first (the fake answers a change once)."""
    change = box[1].corrupt["health"]
    first = run(*box)
    box[1].corrupt["health"] = change
    monkeypatch.setattr(check, "_earlier_pending", lambda paths, now: first.detail)
    return first, run(*box)


# ---- an operation in progress ----------------------------------------------------------------

@pytest.mark.parametrize("state", ["ready", "starting"])
@pytest.mark.parametrize("warning, named", [(running("member.disable"), "member.disable"),
                                            (OLD, "the service does not name it")])
def test_an_operation_is_a_note_first_and_a_warning_at_the_second_look(box, monkeypatch, state, warning, named):
    warned(box[1], warning, state=state)
    first, second = twice(box, monkeypatch)
    text = f"Realm community has an operation in progress ({named})"
    assert first.status == "ok" and text in first.detail, first.detail
    assert second.status == "warn" and second.detail.count(text) == 1, second.detail
    assert warning["message"] in second.detail and "docker logs boxmunge-idp-admin" in second.detail
    assert ("run the restore again" in second.detail) == (warning is OLD)   # it may be a restore's
    monkeypatch.setattr(check, "_earlier_pending", lambda paths, now: second.detail)
    warned(box[1], warning, state=state)
    assert run(*box).status == "warn"     # and it stays one


def test_another_operation_at_the_next_look_is_a_note_again(box, monkeypatch):
    warned(box[1], running("realm.apply"))
    first = run(*box)
    monkeypatch.setattr(check, "_earlier_pending", lambda paths, now: first.detail)
    warned(box[1], running("member.reinvite"))
    assert run(*box).status == "ok"


@pytest.mark.parametrize("warning", [running("restore.finalise"), WAITS])
def test_an_open_restore_of_a_ready_realm_says_to_run_it_again(box, monkeypatch, warning):
    """The file the restore left is gone (removed as health said), and its operation is still open."""
    warned(box[1], warning)
    _, got = twice(box, monkeypatch)
    assert got.status == "warn" and "nothing finishes by itself" in got.detail
    assert "run the restore again (it may need two runs)" in got.detail
    assert "identity restore community <snapshot>" in got.detail and "are refused" in got.detail


def test_with_the_restores_file_there_the_operation_is_named_in_that_warning(box, monkeypatch):
    _restoring(box, "community")
    warned(box[1], running("restore.finalise"))
    _, got = twice(box, monkeypatch)
    assert got.detail.count("Fix:") == 1 and "An interrupted restore.finalise is being resumed." in got.detail
    assert "nothing finishes by itself" in got.detail


def test_a_flush_that_is_reported_as_pending_entries_is_not_reported_twice(box, monkeypatch):
    def change(result):
        result["realms"][0] |= {"warnings": [running("flush")], "journal_pending": 3}
        return result
    box[1].corrupt["health"] = change
    _, got = twice(box, monkeypatch)
    assert got.status == "warn" and got.detail.count("Fix:") == 1 and "operation in progress" not in got.detail


def test_a_set_aside_realm_names_its_open_operation_in_the_same_warning(box):
    warned(box[1], {"code": "realm_start_up_failed", "message": "Step purge."}, running("member.disable"),
           state="start_up_failed")
    got = run(*box)
    assert got.status == "warn" and got.detail.count("Fix:") == 1
    assert "An interrupted member.disable is being resumed." in got.detail


@pytest.mark.parametrize("state", ["awaiting_finalise", "starting"])
def test_a_half_finished_retire_says_to_retire_again_and_never_to_restore(box, state):
    warned(box[1], RETIRE, state=state)
    got = run(*box)
    assert got.status == "warn" and "retiring it began and has not finished" in got.detail, got.detail
    assert "identity retire community" in got.detail and "identity restore" not in got.detail


# ---- a record the service can't read ----------------------------------------------------------

@pytest.mark.parametrize("state", ["ready", "starting", "awaiting_finalise", "start_up_failed"])
@pytest.mark.parametrize("cause", [DENIED, BAD])
def test_an_unreadable_record_is_one_warning_with_the_path_on_the_host(box, state, cause):
    warned(box[1], unreadable(cause), state=state)
    got = run(*box)
    path = host_paths.witness_dir(box[0]) / f"{box[1].realms['community'].realm_id}.intent"
    assert got.status == "warn" and got.detail.count(f"can't read {path}") == 1, got.detail
    assert cause in got.detail and f"sudo mv {path} /root/" in got.detail
    assert "64103" not in got.detail      # the container's own numbers, wrong on the host


# ---- what the host shows ------------------------------------------------------------------------

FRONT_UID = 2**31 - 5


@pytest.fixture
def host(box, monkeypatch):
    """A witness directory as the service keeps it, with this user in admin's place."""
    paths, fake = box
    where = host_paths.witness_dir(paths)
    where.mkdir(parents=True)
    os.chmod(where, 0o750)
    ids = {host_paths.ADMIN: os.geteuid(), host_paths.GROUP: where.stat().st_gid, host_paths.FRONT: FRONT_UID}
    monkeypatch.setattr(witness, "Mapped", lambda offset: SimpleNamespace(uid=ids.__getitem__))
    monkeypatch.setattr(witness, "recorded_offset", lambda paths: 65536)
    monkeypatch.setattr(check, "_witness", witness.look)
    rid = fake.realms["community"].realm_id
    for suffix in witness.RECORDS:
        (where / f"{rid}{suffix}").write_text("{}")
        os.chmod(where / f"{rid}{suffix}", 0o640)
    yield SimpleNamespace(paths=paths, box=box, dir=where, file=lambda suffix: where / f"{rid}{suffix}",
                          live={"community": {"id": rid}})
    os.chmod(where, 0o750)


def test_records_as_the_service_writes_them_are_no_finding(host):
    assert run(*host.box).status == "ok" and witness.look(host.paths, host.live) == witness.Look()


@pytest.mark.parametrize("suffix", witness.RECORDS)
def test_a_record_front_cant_read_is_named_though_the_service_calls_the_realm_ready(host, suffix):
    os.chmod(host.file(suffix), 0o600)
    got = run(*host.box)
    assert got.status == "warn" and got.detail.count("Fix:") == 1, got.detail
    path = host.file(suffix)
    assert f"{path} (owner {os.geteuid()}:" in got.detail and "mode 0600" in got.detail
    assert f"sudo chmod 0640 {path}" in got.detail and "token grants of this realm are refused" in got.detail


def test_several_records_of_a_realm_are_one_finding(host):
    for suffix in witness.RECORDS:
        os.chmod(host.file(suffix), 0o600)
    got = run(*host.box)
    assert got.detail.count("Fix:") == 1 and all(str(host.file(s)) in got.detail for s in witness.RECORDS)


def test_a_record_admin_cant_read_replaces_what_the_service_makes_of_it(host):
    """admin takes the realm for a restored one, and would have the owner restore it."""
    for suffix in witness.RECORDS:
        os.chmod(host.file(suffix), 0o040)
    warned(host.box[1], unreadable(DENIED), state="awaiting_finalise")
    got = run(*host.box)
    assert got.status == "warn" and got.detail.count("Fix:") == 1 and "identity restore" not in got.detail, got.detail


def test_an_unreadable_record_beside_another_wrong_mode_is_still_reported(host):
    os.chmod(host.file(".gen"), 0o600)
    warned(host.box[1], unreadable(BAD))
    got = run(*host.box)
    assert got.detail.count("Fix:") == 2 and BAD in got.detail


def test_a_directory_front_cant_search_is_one_finding_for_every_realm(host):
    os.chmod(host.dir, 0o700)
    os.chmod(host.file(".gen"), 0o600)
    warned(host.box[1], running("member.disable"))
    got = run(*host.box)
    assert got.status == "warn" and got.detail.count("Fix:") == 1, got.detail
    assert f"in {host.dir} (owner" in got.detail and "of every realm are refused" in got.detail
    assert "being restored, though no restore runs" in got.detail
    assert "systemctl restart boxmunge-idp.service" in got.detail and "mode 2750" in got.detail


def test_a_directory_that_can_be_searched_but_not_listed_is_no_problem(host):
    os.chmod(host.dir, 0o710)       # front looks each record up by name
    assert witness.look(host.paths, host.live) == witness.Look()


def test_a_record_that_is_gone_is_no_problem(host):
    host.file(".intent").unlink()
    assert witness.look(host.paths, host.live) == witness.Look()


@pytest.mark.parametrize("suffix, front", [(".gen", True), (".head", True), (".intent", False)])
def test_a_link_in_place_of_a_record_is_named_and_not_followed(host, suffix, front):
    path = host.file(suffix)
    path.rename(host.dir / "elsewhere")
    path.symlink_to("elsewhere")
    [problem] = witness.look(host.paths, host.live).realms["community"]
    assert (problem.front, problem.admin) == (front, False)
    assert f"{path}, is a link" in problem.what and "chown" not in problem.fix
    assert run(*host.box).status == "warn"


def test_a_directory_in_place_of_a_record_stops_both_readers(host):
    host.file(".intent").unlink()
    host.file(".intent").mkdir()
    [problem] = witness.look(host.paths, host.live).realms["community"]
    assert problem.front and problem.admin and "is not a file" in problem.what


@pytest.mark.parametrize("link", [True, False])
def test_a_witness_directory_that_is_a_link_or_gone_is_a_warning(host, link):
    host.dir.rename(host.dir.with_name("moved"))
    if link:
        host.dir.symlink_to("moved")
    got = run(*host.box)
    assert got.status == "warn" and f"{host.dir} {'is not a directory' if link else 'is missing'}" in got.detail
    host.dir.unlink(missing_ok=True)
    host.dir.with_name("moved").rename(host.dir)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
def test_a_directory_that_cant_be_opened_says_so(host):
    os.chmod(host.dir, 0o350)
    got = run(*host.box)
    assert got.status == "warn" and "Could not check the owner and mode" in got.detail and "witness" in got.detail


def test_a_box_without_a_recorded_offset_says_so_and_the_other_checks_go_on(box, monkeypatch):
    monkeypatch.setattr(check, "_witness", witness.look)
    got = run(*box)
    assert got.status == "warn" and "does not record the box's user-namespace offset" in got.detail
    assert "community (auth.example.com)" in got.detail


def test_the_fix_gives_the_owner_as_the_host_numbers_it(box, monkeypatch):
    paths, fake = box
    paths.config_file.write_text("userns: {name: boxmunge-remap, offset: 1048576}\n")
    where = host_paths.witness_dir(paths)
    where.mkdir(parents=True)
    os.chmod(where, 0o755)
    path = where / f"{fake.realms['community'].realm_id}.head"
    path.write_text("{}")
    os.chmod(path, 0o640)
    monkeypatch.setattr(check, "_witness", witness.look)
    assert f"sudo chown 1112679:1112676 {path}" in run(*box).detail


@pytest.mark.parametrize("owner, group, mode, front, admin", [
    (64103, 64100, 0o640, False, False), (64103, 64100, 0o600, True, False), (64103, 64103, 0o640, True, False),
    (0, 0, 0o600, True, True), (0, 0, 0o644, False, False), (0, 64100, 0o640, False, False),
    (64101, 64100, 0o040, True, False), (64103, 64100, 0o040, False, True)])
def test_who_can_read_follows_the_first_class_that_matches(owner, group, mode, front, admin):
    mapped = Mapped(1048576)
    st = SimpleNamespace(st_uid=mapped.uid(owner) if owner else 0, st_gid=mapped.uid(group) if group else 0, st_mode=mode)
    assert witness._blocked(st, mapped, witness.READ) == (front, admin)
