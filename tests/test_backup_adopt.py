# SPDX-License-Identifier: Apache-2.0
"""Adoption (backup_adopt): at the upgrade from a release that predates
signing, root signs the snapshots already on the box, once, through the
signer's own checks, and a problem with one never fails the upgrade.

Tests run unprivileged with root stood in for (running_as_root patched):
the test user owns projects/ and so stands in for the platform owner."""
from __future__ import annotations

import hashlib
import os
import stat
import time

import pytest

from boxmunge import backup_adopt, backup_sign_entry
from boxmunge import snapshot_trust as trust
from boxmunge.backup_adopt import adopt_at_upgrade, pending, retry_pending
from boxmunge.backup import utc_now
from boxmunge.backup_sign_entry import Refused, SignerExit
from boxmunge.backup_signing import parse_sidecar, parse_statement, verify
from boxmunge.backup_signing_key import ensure, read_record, trusted_keys
from boxmunge.fileutil import project_lock
from boxmunge.paths import SELF_TEST_PROJECT
from boxmunge.root_record import read_json, write_json

P, Q = "myapp", "other"
OLD = "0.12.3+abc1234"
SNAP = f"{P}-2026-11-30T020000-0a1b2c3d-nightly.tar.gz.age"
LEGACY = f"{P}-2026-11-29T020000.tar.gz.age"   # a name from before kinds existed
DATA = b"age-encryption.org/v1\n" + b"x" * 3000


@pytest.fixture
def box(paths, monkeypatch):
    paths.config_file.write_text("hostname: box.example.com\n")
    ensure(paths)
    for project in (P, Q):
        paths.project_backups(project).mkdir(parents=True)
    monkeypatch.setattr(backup_adopt, "running_as_root", lambda: True)
    monkeypatch.setattr(backup_sign_entry, "running_as_root", lambda: True)
    return paths


def _snap(paths, name=SNAP, project=P, data=DATA):
    path = paths.project_backups(project) / name
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def _sig(path):
    return path.with_name(path.name + ".sig")


def _statement(paths, path):
    sidecar = parse_sidecar(_sig(path).read_bytes())
    return verify(sidecar, trusted_keys(paths, []))


def _text(lines):
    return "\n".join(t for t, _w in lines)


def test_the_upgrade_from_a_release_before_signing_adopts_each_snapshot(box) -> None:
    a, legacy, b = _snap(box), _snap(box, LEGACY), _snap(box, f"{Q}-2026-11-30T030000-manual"
                                                                 f".tar.gz.age", project=Q)
    lines = adopt_at_upgrade(box, OLD)
    assert "Adopted 3 snapshot(s): myapp 2, other 1" in _text(lines)
    assert not any(w for _t, w in lines)
    stmt = _statement(box, a)
    assert stmt.adopted is True and stmt.name == SNAP and stmt.scope == f"project:{P}"
    assert stmt.created == "2026-11-30T02:00:00Z"
    assert stmt.sha256 == hashlib.sha256(DATA).hexdigest() and stmt.size == len(DATA)
    assert stmt.box == read_record(box).box
    assert _statement(box, legacy).created == "2026-11-29T02:00:00Z"
    assert _statement(box, b).scope == f"project:{Q}"
    st = os.lstat(_sig(a))
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid()
    assert sorted(os.listdir(box.project_backups(P))) == sorted([SNAP, LEGACY, SNAP + ".sig",
                                                                 LEGACY + ".sig"])
    assert not box.adopt_pending.exists()


def test_upgrade_skips_self_test_but_adopts_registered_namespace_snapshot(box) -> None:
    legacy = "boxmunge-web"
    (box.state / "projects.txt").write_text(legacy + "\n" + SELF_TEST_PROJECT + "\n")
    snapshots = {}
    for project in (legacy, SELF_TEST_PROJECT):
        box.project_backups(project).mkdir(parents=True)
        snapshots[project] = _snap(box, SNAP.replace(P, project), project=project)
    lines = adopt_at_upgrade(box, OLD)
    assert not _sig(snapshots[SELF_TEST_PROJECT]).exists()
    assert _statement(box, snapshots[legacy]).scope == f"project:{legacy}"
    assert f"Adopted 1 snapshot(s): {legacy} 1" in _text(lines)
    assert not box.adopt_pending.exists()


@pytest.mark.parametrize("replaced", ["0.12.4", "0.12.4+abc1234", "0.12.4-rc.1", "0.12.5",
                                      "0.13.0-rc.1"])
def test_a_box_that_already_signs_adopts_nothing(box, replaced) -> None:
    path = _snap(box)
    assert "Not needed" in _text(adopt_at_upgrade(box, replaced))
    assert not _sig(path).exists()


@pytest.mark.parametrize("replaced", ["0.12.3", "0.12.3-rc.2", "0.11.11+abc", "0.0.0"])
def test_any_release_before_signing_counts(replaced) -> None:
    assert backup_adopt.predates_signing(replaced)


def test_an_unreadable_replaced_version_adopts_nothing_and_warns(box) -> None:
    path = _snap(box)
    [(text, warning)] = adopt_at_upgrade(box, "garbage")
    assert warning and "--allow-unsigned" in text
    assert not _sig(path).exists()


def test_not_as_root_nothing_is_adopted(box, monkeypatch) -> None:
    monkeypatch.setattr(backup_adopt, "running_as_root", lambda: False)
    path = _snap(box)
    [(text, warning)] = adopt_at_upgrade(box, OLD)
    assert warning and "only root" in text and not _sig(path).exists()


def test_a_second_run_changes_nothing(box) -> None:
    path = _snap(box)
    adopt_at_upgrade(box, OLD)
    first = _sig(path).read_bytes()
    lines = adopt_at_upgrade(box, OLD)
    assert "Adopted 0 snapshot(s); 1 already had a signature file" in _text(lines)
    assert _sig(path).read_bytes() == first


def test_a_snapshot_with_a_signature_file_is_left_alone(box) -> None:
    path = _snap(box)
    _sig(path).write_bytes(b"whatever was there")
    adopt_at_upgrade(box, OLD)
    assert _sig(path).read_bytes() == b"whatever was there"


def _skipped(box, needle: str) -> None:
    lines = adopt_at_upgrade(box, OLD)
    warnings = [t for t, w in lines if w]
    assert any(needle in t and "--allow-unsigned" in t for t in warnings), lines


def test_a_symlinked_snapshot_is_not_adopted(box, tmp_path) -> None:
    target = tmp_path / "elsewhere"
    target.write_bytes(DATA)
    (box.project_backups(P) / SNAP).symlink_to(target)
    _skipped(box, "is a link")
    assert not os.path.lexists(box.project_backups(P) / (SNAP + ".sig"))


def test_a_hardlinked_snapshot_is_not_adopted(box, tmp_path) -> None:
    path = _snap(box)
    os.link(path, tmp_path / "second-name")
    _skipped(box, "hard link")
    assert not _sig(path).exists()


def test_a_snapshot_not_the_platform_owners_is_not_adopted(box, monkeypatch) -> None:
    path = _snap(box)
    real = os.fstat

    def fstat(fd: int) -> os.stat_result:
        st = real(fd)
        if not stat.S_ISREG(st.st_mode):
            return st
        fields = list(st)
        fields[4] = os.getuid() + 1
        return os.stat_result(fields)
    monkeypatch.setattr(backup_sign_entry.os, "fstat", fstat)
    _skipped(box, "not the platform owner")
    assert not _sig(path).exists()


def test_an_oversize_snapshot_is_not_adopted(box) -> None:
    box.config_file.write_text(box.config_file.read_text() + "backup_signing:\n  max_size: 1M\n")
    path = _snap(box, data=b"x" * (1024 * 1024 + 1))
    _skipped(box, "backup_signing.max_size")
    assert not _sig(path).exists()


@pytest.mark.parametrize("name", [
    f"{Q}-2026-11-30T020000-0a1b2c3d-nightly.tar.gz.age",   # another project's name
    f"{P}-2026-13-30T020000-0a1b2c3d-nightly.tar.gz.age",   # no such month
    f"{P}-2026-11-30T020000-0a1b2c3d-bogus.tar.gz.age",     # no such kind
    f"evil-{P}.tar.gz.age",
])
def test_a_name_that_is_not_this_projects_snapshot_is_not_adopted(box, name) -> None:
    path = _snap(box, name)
    _skipped(box, "not named as a snapshot")
    assert not _sig(path).exists()


def test_a_name_dated_after_the_upgrade_is_not_adopted(box) -> None:
    """Adopted, it would be restore's default pick until 2099."""
    path = _snap(box, f"{P}-2099-01-01T000000-0a1b2c3d-nightly.tar.gz.age")
    _skipped(box, "after the upgrade")
    assert not _sig(path).exists()


def test_a_name_within_the_clock_slack_is_adopted(box) -> None:
    from datetime import timedelta
    soon = (utc_now() + timedelta(minutes=5)).strftime("%Y-%m-%dT%H%M%S")
    path = _snap(box, f"{P}-{soon}-0a1b2c3d-manual.tar.gz.age")
    adopt_at_upgrade(box, OLD)
    assert _statement(box, path).adopted is True


def test_the_retry_refuses_a_name_dated_after_the_upgrade_it_recorded(box) -> None:
    from datetime import timedelta
    soon = (utc_now() + timedelta(minutes=5)).strftime("%Y-%m-%dT%H%M%S")   # within the slack
    path = _snap(box, f"{P}-{soon}-0a1b2c3d-manual.tar.gz.age")
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)   # busy: recorded
    record = read_json(box, box.adopt_pending, "x")
    record[P]["at"] = "2026-01-01T00:00:00Z"   # the upgrade was long ago
    write_json(box, box.adopt_pending, record, "x")
    report = retry_pending(box)
    assert report is not None and report.adopted == []
    assert any("after the upgrade" in why for _p, _n, why in report.skipped)
    assert not _sig(path).exists()


def test_a_malformed_record_is_refused_naming_the_file(box) -> None:
    box.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    box.adopt_pending.write_text('{"myapp": {"why": "busy", "at": "yesterday", "files": {}}}')
    with pytest.raises(backup_adopt.RecordError, match="adopt-pending.json"):
        retry_pending(box)


def test_a_directory_named_as_a_snapshot_is_not_adopted(box) -> None:
    (box.project_backups(P) / SNAP).mkdir()
    _skipped(box, "")
    assert not os.path.lexists(box.project_backups(P) / (SNAP + ".sig"))


def test_other_files_in_backups_are_ignored(box) -> None:
    for name in (".dump-abc", ".encrypt-0123456789ab.tmp", "notes.txt"):
        _snap(box, name)
    lines = adopt_at_upgrade(box, OLD)
    assert not any(w for _t, w in lines) and "Adopted 0" in _text(lines)


def test_a_symlinked_backups_dir_adopts_nothing_there(box, tmp_path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / SNAP).write_bytes(DATA)
    box.project_backups(P).rmdir()
    box.project_backups(P).symlink_to(elsewhere)
    _skipped(box, "is a link or not a directory")
    assert not (elsewhere / (SNAP + ".sig")).exists()


def test_a_busy_project_is_recorded_and_adopted_by_the_retry(box) -> None:
    path = _snap(box)
    other = _snap(box, f"{Q}-2026-11-30T030000-manual.tar.gz.age", project=Q)
    with project_lock(P, box):
        lines = adopt_at_upgrade(box, OLD)
    assert any(w and "Deferred: myapp: busy" in t for t, w in lines)
    assert _sig(other).exists() and not _sig(path).exists()
    record = read_json(box, box.adopt_pending, "x")
    assert list(record) == [P] and list(record[P]["files"]) == [SNAP]
    assert stat.S_IMODE(os.lstat(box.adopt_pending).st_mode) == 0o600
    assert pending(box) == {P: 1}

    with project_lock(P, box):
        report = retry_pending(box)   # still busy: kept
    assert report is not None and report.deferred == {P: "busy with another operation"}
    assert pending(box) == {P: 1}

    report = retry_pending(box)
    assert report is not None and [n for _p, n, _d in report.adopted] == [SNAP]
    assert _statement(box, path).adopted is True
    assert pending(box) == {} and retry_pending(box) is None


def test_the_retry_adopts_only_what_was_recorded(box) -> None:
    path = _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    dropped_later = _snap(box, f"{P}-2026-12-01T020000-0a1b2c3d-manual.tar.gz.age")
    retry_pending(box)
    assert _sig(path).exists() and not _sig(dropped_later).exists()


def test_the_retry_drops_a_snapshot_whose_identity_changed(box) -> None:
    path = _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    path.unlink()
    _snap(box, data=b"age-encryption.org/v1\nsomething else")
    report = retry_pending(box)
    assert report is not None and report.adopted == []
    assert any("changed after the upgrade recorded it" in why for _p, _n, why in report.skipped)
    assert not _sig(path).exists() and pending(box) == {}


def test_a_broken_key_defers_every_project_and_never_raises(box) -> None:
    path = _snap(box)
    box.backup_signing_key.chmod(0o644)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "Deferred: myapp" in t and "signer refused (key)" in t for t, w in lines)
    assert not _sig(path).exists() and pending(box) == {P: 1}
    box.backup_signing_key.chmod(0o600)
    retry_pending(box)
    assert _statement(box, path).adopted is True and pending(box) == {}


def test_one_projects_failure_does_not_stop_the_others(box, monkeypatch) -> None:
    mine = _snap(box)
    theirs = _snap(box, f"{Q}-2026-11-30T030000-manual.tar.gz.age", project=Q)
    real = backup_sign_entry.adopt

    def adopt(paths, backups_fd, project, *args):
        if project == P:
            raise RuntimeError("disk on fire")
        return real(paths, backups_fd, project, *args)
    monkeypatch.setattr(backup_sign_entry, "adopt", adopt)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "Deferred: myapp: RuntimeError: disk on fire" in t for t, w in lines)
    assert _sig(theirs).exists() and not _sig(mine).exists()
    assert pending(box) == {P: 1}


def test_a_project_that_cannot_be_walked_does_not_stop_the_others(box, monkeypatch) -> None:
    theirs = _snap(box, f"{Q}-2026-11-30T030000-manual.tar.gz.age", project=Q)
    _snap(box)
    real = backup_adopt._Run.adopt

    def walk(self, projects_fd, only):
        if self.project == P:
            raise ValueError("unexpected")
        return real(self, projects_fd, only)
    monkeypatch.setattr(backup_adopt._Run, "adopt", walk)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "adoption failed (ValueError: unexpected)" in t for t, w in lines)
    assert _sig(theirs).exists()


def test_a_signature_file_that_appears_meanwhile_is_left_alone(box, monkeypatch) -> None:
    path = _snap(box)
    real = backup_sign_entry.adopt

    def adopt(*args):
        out = real(*args)
        _sig(path).write_bytes(b"planted")
        return out
    monkeypatch.setattr(backup_sign_entry, "adopt", adopt)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "appeared beside it" in t for t, w in lines)
    assert _sig(path).read_bytes() == b"planted"
    assert not [n for n in os.listdir(box.project_backups(P)) if n.startswith(".sig-")]


def test_the_signer_adopts_for_root_only(box, monkeypatch) -> None:
    monkeypatch.setattr(backup_sign_entry, "running_as_root", lambda: False)
    _snap(box)
    fd = os.open(box.project_backups(P), os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(Refused) as e:
            backup_sign_entry.adopt(box, fd, P, SNAP, os.getuid(), utc_now(),
                                    backup_sign_entry.identity(os.lstat(_snap(box))))
    finally:
        os.close(fd)
    assert e.value.code == SignerExit.CALLER_REFUSED


def test_adoption_has_no_argv_form(box, capsysbinary) -> None:
    """deploy's sudo rule reaches the wrapper's argv only: adopt is not there."""
    _snap(box)
    rc = backup_sign_entry.run(["adopt", P, SNAP], {"SUDO_UID": str(os.getuid())}, box, 0)
    assert rc == SignerExit.USAGE and not _sig(box.project_backups(P) / SNAP).exists()


def test_an_adopted_statement_round_trips_as_canonical_text(box) -> None:
    path = _snap(box)
    adopt_at_upgrade(box, OLD)
    sidecar = parse_sidecar(_sig(path).read_bytes())
    assert parse_statement(sidecar.statement).adopted is True


def test_restore_accepts_an_adopted_snapshot_and_says_so(box) -> None:
    path = _snap(box)
    adopt_at_upgrade(box, OLD)
    with trust.open_verified(box, P, SNAP, trust.TrustOptions()) as verified:
        assert verified.status == "adopted"
        assert any(line.startswith("Adopted (signed ") for line in verified.describe())
    assert path.exists()


def test_root_check_all_retries_the_deferred_adoptions(box, monkeypatch) -> None:
    from boxmunge.commands import check_all
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    path = _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    assert check_all.run_check_all(box, read_only=False) < 2
    assert _statement(box, path).adopted is True and pending(box) == {}


def test_a_failing_retry_is_a_warning_of_check_all_never_critical(box, monkeypatch) -> None:
    from boxmunge.commands import check_all

    def broken(paths):
        raise backup_adopt.RecordError("the record is not JSON")
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    monkeypatch.setattr(backup_adopt, "retry_pending", broken)
    assert check_all.run_check_all(box, read_only=False) == 1


def test_check_all_not_as_root_leaves_the_record_alone(box, monkeypatch) -> None:
    from boxmunge.commands import check_all
    monkeypatch.setattr(check_all, "running_as_root", lambda: False)
    _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    check_all.run_check_all(box, read_only=False)
    assert pending(box) == {P: 1}


def test_a_file_swapped_in_after_it_was_listed_is_not_adopted(box, monkeypatch) -> None:
    """The signer compares the descriptor it hashes with the identity listed."""
    path = _snap(box)
    real = backup_sign_entry._open_plain

    def swap_then_open(backups_fd, name, where, missing):
        planted = box.project_backups(P) / "planted"
        planted.write_bytes(DATA)   # same size, other inode
        os.replace(planted, path)
        return real(backups_fd, name, where, missing)
    monkeypatch.setattr(backup_sign_entry, "_open_plain", swap_then_open)
    _skipped(box, "replaced or rewritten since")
    assert not _sig(path).exists()


def test_a_file_rewritten_while_it_is_hashed_is_not_adopted(box, monkeypatch) -> None:
    path = _snap(box)
    real = backup_sign_entry._hash

    def hash_then_rewrite(fd, *args):
        digest = real(fd, *args)
        time.sleep(0.02)   # past the kernel's ctime tick
        with open(path, "r+b") as f:
            f.write(b"X")
        return digest
    monkeypatch.setattr(backup_sign_entry, "_hash", hash_then_rewrite)
    _skipped(box, "written to while it was being signed")
    assert not _sig(path).exists()


def test_the_retry_refuses_a_recorded_file_swapped_after_its_listing(box, monkeypatch) -> None:
    path = _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    real = backup_sign_entry._open_plain

    def swap_then_open(backups_fd, name, where, missing):
        planted = box.project_backups(P) / "planted"
        planted.write_bytes(DATA)
        os.replace(planted, path)
        return real(backups_fd, name, where, missing)
    monkeypatch.setattr(backup_sign_entry, "_open_plain", swap_then_open)
    report = retry_pending(box)
    assert report is not None and report.adopted == []
    assert any("replaced or rewritten" in why for _p, _n, why in report.skipped)
    assert not _sig(path).exists() and pending(box) == {}


def test_out_of_time_the_apply_hands_the_rest_to_check_all(box, monkeypatch) -> None:
    """The timers wait for the apply: adoption stops at its budget."""
    path = _snap(box)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "continues in the background" in t for t, w in lines)
    assert not _sig(path).exists() and pending(box) == {P: 1}
    retry_pending(box)
    assert _statement(box, path).adopted is True and pending(box) == {}


def test_a_hash_past_the_apply_budget_is_deferred_not_refused(box, monkeypatch) -> None:
    """Started in time, its hash stops where only ssh-keygen's share of the
    budget is left: the file is handed to check-all, not refused."""
    path = _snap(box)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0.5)
    monkeypatch.setattr(backup_adopt, "SIGN_RESERVE", 0)   # start it; its hash is out of time
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "Deferred: myapp" in t and "continues in the background" in t
               for t, w in lines)
    assert pending(box) == {P: 1} and not _sig(path).exists()


def test_the_newest_snapshots_come_first_and_a_project_is_capped(box, monkeypatch) -> None:
    monkeypatch.setattr(backup_adopt, "MAX_PER_PROJECT", 2)
    old, mid, new = (_snap(box, f"{P}-2026-11-{d}T020000-0a1b2c3d-nightly.tar.gz.age")
                     for d in ("01", "02", "03"))
    lines = adopt_at_upgrade(box, OLD)
    assert _sig(new).exists() and _sig(mid).exists() and not _sig(old).exists()
    capped = [t for t, w in lines if w and "past the newest 2" in t]
    assert len(capped) == 1 and old.name in capped[0]


def test_the_pending_record_holds_only_snapshot_names_and_is_capped(box, monkeypatch) -> None:
    monkeypatch.setattr(backup_adopt, "MAX_PENDING", 1)
    _snap(box, f"{P}-2026-11-01T020000-0a1b2c3d-nightly.tar.gz.age")
    newest = _snap(box, f"{P}-2026-11-02T020000-0a1b2c3d-nightly.tar.gz.age")
    _snap(box, f"evil-{P}.tar.gz.age")
    with project_lock(P, box):
        lines = adopt_at_upgrade(box, OLD)
    record = read_json(box, box.adopt_pending, "x")
    assert list(record[P]["files"]) == [newest.name]
    text = _text(lines)
    assert f"evil-{P}.tar.gz.age" in text
    assert "1 snapshot(s) of 1 project(s) (myapp 1) were not queued" in text
    assert record[P]["dropped"] == 1 and backup_adopt.dropped(box) == {P: 1}


def test_a_lock_that_cannot_be_taken_defers_the_project(box, monkeypatch) -> None:
    path = _snap(box)

    def broken(project, paths):
        raise PermissionError("lock file")
    monkeypatch.setattr(backup_adopt, "project_lock", broken)
    lines = adopt_at_upgrade(box, OLD)
    assert any(w and "Deferred: myapp: its lock could not be taken" in t for t, w in lines)
    assert pending(box) == {P: 1} and not _sig(path).exists()


def test_names_dated_after_the_upgrade_take_no_place_from_real_snapshots(box) -> None:
    """Over MAX_PER_PROJECT fakes dated 2099 would otherwise fill every place."""
    bdir = box.project_backups(P)
    for n in range(backup_adopt.MAX_PER_PROJECT + 10):
        (bdir / f"{P}-2099-01-01T{n // 60:04d}{n % 60:02d}-0a1b2c3d-nightly.tar.gz.age"
         ).write_bytes(b"x")
    real = [_snap(box), _snap(box, LEGACY)]
    lines = adopt_at_upgrade(box, OLD)
    assert all(_statement(box, path).adopted for path in real)
    future = [t for t, w in lines if w and "dated after the upgrade" in t]
    assert len(future) == 1 and f"{backup_adopt.MAX_PER_PROJECT + 10} snapshot" in future[0]
    assert len(lines) == 2   # the summary and that one line


def test_the_signer_refuses_a_name_dated_after_the_upgrade(box) -> None:
    name = f"{P}-2099-01-01T000000-0a1b2c3d-nightly.tar.gz.age"
    path = _snap(box, name)
    fd = os.open(box.project_backups(P), os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(Refused) as e:
            backup_sign_entry.adopt(box, fd, P, name, os.getuid(), utc_now(),
                                    backup_sign_entry.identity(os.lstat(path)))
    finally:
        os.close(fd)
    assert e.value.reason == "future-name"


def _timeout_for(name: str, monkeypatch) -> list:
    """The signer's hash runs past its limit for `name` only."""
    real, seen = backup_sign_entry._hash, []

    def hashing(fd, size, max_size, where, until=None):
        seen.append(until)
        if where.name == name:
            raise Refused(SignerExit.TIMEOUT, "timeout", f"hashing {where} ran past its limit")
        return real(fd, size, max_size, where, until)
    monkeypatch.setattr(backup_sign_entry, "_hash", hashing)
    return seen


def test_a_file_whose_hash_keeps_timing_out_stops_being_retried(box, monkeypatch) -> None:
    newest, older = _snap(box), _snap(box, LEGACY)
    _timeout_for(SNAP, monkeypatch)
    lines = adopt_at_upgrade(box, OLD)
    assert _statement(box, older).adopted is True   # not held behind it
    assert any(w and "try 1 of 3" in t for t, w in lines) and pending(box) == {P: 1}
    retry_pending(box)
    assert read_json(box, box.adopt_pending, "x")[P]["tries"] == {SNAP: 2}
    report = retry_pending(box)
    assert report is not None and pending(box) == {}
    assert [why for _p, n, why in report.skipped if n == SNAP] == [
        "not adoptable: hashing it ran past its time limit 3 times"]
    assert not _sig(newest).exists()


def test_the_retry_bounds_each_hash(box, monkeypatch) -> None:
    _snap(box)
    with project_lock(P, box):
        adopt_at_upgrade(box, OLD)
    seen = _timeout_for("none", monkeypatch)
    started = time.monotonic()
    retry_pending(box)
    limit = started + backup_adopt.RETRY_BUDGET + backup_adopt.RETRY_FILE_EXTRA + 1
    assert seen and all(until is not None and until <= limit for until in seen)


def test_the_retry_takes_the_project_with_the_newest_snapshot_first(box) -> None:
    _snap(box)   # myapp, 11-30: first alphabetically, older
    _snap(box, f"{Q}-2026-12-01T030000-manual.tar.gz.age", project=Q)
    with project_lock(P, box), project_lock(Q, box):
        adopt_at_upgrade(box, OLD)   # both busy: recorded
    report = retry_pending(box)
    assert report is not None and [p for p, _n, _d in report.adopted] == [Q, P]


def test_project_listing_uses_the_open_directory_and_excludes_internal_projects(box, monkeypatch):
    from boxmunge.paths import BoxPaths, PLUGIN_PROJECT_STAGE, SELF_TEST_PROJECT
    for name in (PLUGIN_PROJECT_STAGE, SELF_TEST_PROJECT):
        (box.projects / name).mkdir()
    monkeypatch.setattr(BoxPaths, "project_entries", lambda self: pytest.fail("path listing used"))
    fd = os.open(box.projects, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # Replacing the path must not change the directory whose entries are examined.
        held = box.projects.with_name("held-projects")
        box.projects.rename(held)
        box.projects.mkdir()
        (box.projects / "replacement").mkdir()
        assert backup_adopt._project_names(fd) == [P, Q]
    finally:
        os.close(fd)
