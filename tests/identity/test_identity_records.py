# SPDX-License-Identifier: Apache-2.0
"""An operation in progress in a realm, and records the identity service can't read (contract
2.12): what health makes of them."""
from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.health_checks import identity as check
from boxmunge.health_checks import identity_witness as witness
from boxmunge.identity import host_paths
from boxmunge.identity.host_setup import Mapped
from tests.identity.health_fakes import install
from tests.identity.intent_messages import BAD, DENIED, OLD, RETIRE, TAMPERED, WAITS, running, unreadable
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


def intent_path(box) -> Path:
    return host_paths.witness_dir(box[0]) / f"{box[1].realms['community'].realm_id}.intent"


def line(got) -> str:
    """The realm's own line in the detail."""
    return next(part for part in got.detail.split(" | ") if part.startswith("community (auth.example.com)"))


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
    assert line(got).endswith("sign-in refused")


# ---- a record the service can't read ----------------------------------------------------------

@pytest.mark.parametrize("state", ["ready", "starting", "awaiting_finalise", "start_up_failed"])
@pytest.mark.parametrize("cause", [DENIED, BAD])
def test_an_unreadable_record_is_one_warning_with_the_path_on_the_host(box, state, cause):
    warned(box[1], unreadable(cause), state=state)
    got = run(*box)
    path = intent_path(box)
    assert got.status == "warn" and got.detail.count(f"can't read {path}") == 1, got.detail
    assert cause in got.detail and "sign-in refused" in line(got) and ", ok" not in line(got)
    assert (f"sudo mv {path} /root/" in got.detail) == (cause == BAD)
    # whoever was being removed gets back in with the move, so that is said before the command
    assert -1 < got.detail.index("someone whose removal had not finished") < got.detail.index("sudo mv")
    assert "chown 64103" not in got.detail      # the container's own numbers, wrong on the host


def only_as_a_last_resort(got: str, path) -> bool:
    """The record is moved, on its own disk, only once everything else has been tried."""
    before, last, after = got.partition("Only if the same error is still there once the disk has been seen to")
    aside = path.parent.parent / f"{path.name}.unreadable"
    return bool(last) and "sudo mv" not in before and "Don't move the record away before that" in before \
        and f"sudo mv {path} {aside};" in after and "a restore stops at it too" in after \
        and after.index("sudo mv") < after.index("do it again") < after.index("identity restore community")


def test_an_error_from_a_record_moves_it_away_last_and_gives_the_hosts_numbers(box, monkeypatch):
    """Too many open files, say, or an access list: the owner and mode look right."""
    monkeypatch.setattr(check, "_witness", lambda paths, live: witness.Look(mapped=Mapped(1048576)))
    warned(box[1], unreadable(DENIED))
    got = run(*box).detail
    path = intent_path(box)
    assert only_as_a_last_resort(got, path), got
    assert f"sudo ls -ld {path.parent} {path} (needs root) shows a + after the mode" in got and "getfacl" not in got
    assert "owner 1112679:1112676 and mode 2750" in got and "mode 0640" in got and "damaged" not in got


@pytest.mark.parametrize("mapped", [None, Mapped(1048576)])
def test_when_the_host_look_failed_too_the_fix_says_so(box, monkeypatch, mapped):
    monkeypatch.setattr(check, "_witness", lambda paths, live: witness.Look(failed="EMFILE", mapped=mapped))
    warned(box[1], unreadable(DENIED))
    got = run(*box).detail
    assert "their owner and mode could not be checked on the host (EMFILE)" in got
    assert only_as_a_last_resort(got, intent_path(box)), got
    assert ("sudo chown 1112679:1112676" in got) == (mapped is not None)
    assert ("plus the user-namespace offset" in got) == (mapped is None)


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
    got = run(*host.box)
    assert got.status == "ok" and line(got).endswith(", ok") and witness.look(host.paths, host.live) == witness.Look()


@pytest.mark.parametrize("suffix", witness.RECORDS)
def test_a_record_front_cant_read_is_named_though_the_service_calls_the_realm_ready(host, suffix):
    os.chmod(host.file(suffix), 0o600)
    got = run(*host.box)
    assert got.status == "warn" and got.detail.count("Fix:") == 1, got.detail
    path = host.file(suffix)
    assert f"{path} (owner {os.geteuid()}:" in got.detail and "mode 0600" in got.detail
    assert line(got).endswith("sign-in refused")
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
    assert line(got).endswith("changes refused") and "don't restore anything because of its reports" in got.detail


@pytest.mark.parametrize("closed", [".gen", "directory", "linked"])
def test_a_store_called_altered_for_a_record_admin_cant_read_is_not_reported_as_that(host, closed):
    """Without the generation it takes the store's own -wal for another store's."""
    if closed == "linked":
        host.file(".gen").unlink()
        host.file(".gen").symlink_to("nowhere")
    elif closed == "directory":
        os.chmod(host.dir, 0o050)
    else:
        os.chmod(host.file(".gen"), 0o040)
    warned(host.box[1], TAMPERED, state="awaiting_finalise")
    got = run(*host.box)
    assert got.status == "warn" and "looks altered" not in got.detail, got.detail
    assert "The service then checks the data again" in got.detail
    os.chmod(host.dir, 0o750)


@pytest.mark.parametrize("wrong", [None, (".gen", 0o600), (".head", 0o040), (".intent", 0o040)])
def test_an_altered_store_is_an_error_whenever_admin_can_read_the_generation(host, wrong):
    if wrong:
        os.chmod(host.file(wrong[0]), wrong[1])
    warned(host.box[1], TAMPERED, state="awaiting_finalise")
    got = run(*host.box)
    assert got.status == "error" and "looks altered" in got.detail and got.detail.count("looks altered") == 1
    # Where admin can't read another record, that finding says not to restore yet, and so does this one.
    first = f"Fix: {witness.MEND_FIRST}restore it" if wrong and wrong[1] == 0o040 else "Fix: restore it"
    assert first in got.detail, got.detail


@pytest.mark.parametrize("chain, status", [
    (["a", "b"], "error"), (["a", "b", "nowhere"], "warn"), (["a", "a"], "warn"), (["a", "/etc/elsewhere"], "error"),
    (["a", "closed"], "warn"), (["a", "."], "warn")])
def test_a_link_to_a_link_is_judged_by_what_admin_reads_at_its_end(host, chain, status):
    """The generation behind links: the altered store stays an error unless admin surely can't read it."""
    generation = host.file(".gen")
    generation.rename(host.dir / "b")
    (host.dir / "closed").write_text("{}")
    os.chmod(host.dir / "closed", 0o040)
    if chain[-1] != "b":
        (host.dir / "b").unlink()
    for name, target in zip([generation.name, *chain], chain):
        if not (host.dir / name).is_symlink():
            (host.dir / name).symlink_to(target)
    warned(host.box[1], TAMPERED, state="awaiting_finalise")
    got = run(*host.box)
    assert got.status == status and ("looks altered" in got.detail) == (status == "error"), got.detail
    assert f"{generation}, is a link" in got.detail
    # What such a target is inside admin's container isn't known here, so nothing is restored yet.
    assert (witness.MEND_FIRST in got.detail) == chain[-1].startswith("/")


def test_a_chain_longer_than_linux_follows_is_not_read(host):
    generation = host.file(".gen")
    generation.rename(host.dir / "end")
    names = [generation.name, *(f"l{n}" for n in range(witness.LINKS)), "end"]
    for name, target in zip(names, names[1:]):
        (host.dir / name).symlink_to(target)
    assert witness.look(host.paths, host.live).explains_altered("community")
    generation.unlink()
    generation.symlink_to(names[2])     # one fewer
    assert not witness.look(host.paths, host.live).explains_state("community")


@pytest.mark.parametrize("failed, warnings", [("EMFILE", [TAMPERED]), (None, [TAMPERED, unreadable(DENIED)])])
def test_a_restore_waits_until_the_records_are_known_to_be_readable(box, monkeypatch, failed, warnings):
    monkeypatch.setattr(check, "_witness", lambda paths, live: witness.Look(failed=failed))
    warned(box[1], *warnings, state="awaiting_finalise")
    got = run(*box)
    assert got.status == "error" and "looks altered" in got.detail
    assert got.detail.count("first make sure that the identity service can read its records") == (2 if failed else 1)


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
    assert "being restored, though no restore runs" in got.detail and line(got).endswith("sign-in refused")
    assert "systemctl restart boxmunge-idp.service" in got.detail and "mode 2750" in got.detail


@pytest.mark.parametrize("closed", [(".gen",), (".gen", ".intent"), (".head", ".intent")])
def test_behind_a_directory_front_cant_search_what_admin_cant_read_is_named_too(host, closed):
    for suffix in closed:
        os.chmod(host.file(suffix), 0o040)
    for suffix in set(witness.RECORDS) - set(closed):
        os.chmod(host.file(suffix), 0o600)      # closed to front alone: the directory's finding covers it
    os.chmod(host.dir, 0o700)
    warned(host.box[1], TAMPERED, *([unreadable(DENIED)] if ".intent" in closed else []), state="awaiting_finalise")
    got = run(*host.box)
    altered = ".gen" not in closed
    assert ("looks altered" in got.detail) == altered and got.detail.count("Fix:") == 2 + altered, got.detail
    assert got.status == ("error" if altered else "warn") and "owner and mode let" not in got.detail
    assert f"in {host.dir} (owner" in got.detail and "don't restore anything because of its reports" in got.detail
    assert all((str(host.file(s)) in got.detail) == (s in closed) for s in witness.RECORDS)
    assert line(got).endswith("sign-in refused")


def test_behind_a_directory_front_cant_search_a_link_admin_reads_is_left_out(host):
    host.file(".gen").rename(host.dir / "elsewhere")
    host.file(".gen").symlink_to("elsewhere")
    os.chmod(host.dir, 0o700)
    assert witness.look(host.paths, host.live).realms == {}
    (host.dir / "elsewhere").unlink()
    [problem] = witness.look(host.paths, host.live).realms["community"]
    assert problem.admin and "is a link" in problem.what


def test_a_directory_admin_cant_write_is_a_warning_that_changes_fail(host):
    os.chmod(host.file(".gen"), 0o600)      # a record is still looked at
    os.chmod(host.dir, 0o550)
    got = run(*host.box)
    assert got.status == "warn" and got.detail.count("Fix:") == 2, got.detail
    assert "can't write its records in" in got.detail and "Sign-in goes on" in got.detail
    os.chmod(host.file(".gen"), 0o640)
    assert line(run(*host.box)).endswith("changes refused")
    os.chmod(host.dir, 0o750)


@pytest.mark.parametrize("mode, problem", [(0o040550, True), (0o040350, True), (0o040750, False), (0o042750, False)])
def test_admin_writes_and_syncs_so_it_needs_both_bits(mode, problem):
    mapped = Mapped(1048576)
    st = SimpleNamespace(st_uid=mapped.uid(64103), st_gid=mapped.uid(64100), st_mode=mode)
    got = witness._directory(host_paths.witness_dir(SimpleNamespace(root=Path("/x"))), st, mapped)
    assert (got is not None) == problem and (got is None or (got.front, got.admin, got.changes) == (False, False, True))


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
    assert ("next start fails" in got.detail) == link and ("don't restart the service" in got.detail) != link
    host.dir.unlink(missing_ok=True)
    host.dir.with_name("moved").rename(host.dir)


def test_a_directory_that_cant_be_opened_says_so(host, monkeypatch):
    def refuse(path, *args, **kw):
        if path == host.dir.name:
            raise OSError(24, "Too many open files")
        return real(path, *args, **kw)
    real = os.open
    monkeypatch.setattr(witness.os, "open", refuse)
    got = run(*host.box)
    monkeypatch.undo()
    assert got.status == "warn" and "Could not check the owner and mode" in got.detail and "Too many open files" in got.detail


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
