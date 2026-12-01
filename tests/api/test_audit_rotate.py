# SPDX-License-Identifier: Apache-2.0
"""Monthly rotation of the audit log by root: the attribute is cleared only
for the moves, every archive and the new active file end up append-only, and
12 archives are kept."""
from __future__ import annotations

import errno
import os
import stat
import sys
from datetime import date

from unittest.mock import patch

import pytest

from boxmunge.api import audit_rotate, audit_seal
from boxmunge.api.audit_rotate import AUDIT_ARCHIVES_KEPT, rotate
from boxmunge.api.audit_seal import SealError, seal
from boxmunge.paths import BoxPaths
from tests.api.fake_attr import install

DAY = date(2026, 12, 1)


@pytest.fixture
def attr(monkeypatch):
    return install(monkeypatch)


@pytest.fixture
def sealed(paths, attr):
    seal(paths)
    with open(paths.audit_log, "a") as f:
        f.write('{"outcome":"accepted"}\n')
    return paths


def test_rotate_archives_with_append_kept_and_new_file_sealed(sealed, attr) -> None:
    old_ino = os.lstat(sealed.audit_log).st_ino
    assert rotate(sealed, DAY).archive == "audit.jsonl.2026-12-01"
    archive = sealed.logs / "audit.jsonl.2026-12-01"
    assert os.lstat(archive).st_ino == old_ino
    assert archive.read_text() == '{"outcome":"accepted"}\n'
    assert attr.append_only(archive)
    st = os.lstat(sealed.audit_log)
    assert st.st_ino != old_ino and st.st_size == 0
    assert stat.S_IMODE(st.st_mode) == 0o640 and st.st_uid == os.getuid()
    assert attr.append_only(sealed.audit_log)


def test_rotate_adopts_a_file_a_writer_created_mid_rotation(sealed, attr, monkeypatch) -> None:
    """A writer that finds the name gone and creates it (dev mode does) keeps
    its lines: rotation opens without O_EXCL and seals the file it finds."""
    real_rename = os.rename

    def rename_then_writer_creates(src, dst, *a, **k):
        real_rename(src, dst, *a, **k)
        if str(src) != sealed.audit_log.name:   # renamed beneath logs/'s descriptor
            return
        with open(sealed.audit_log, "w") as f:
            f.write('{"outcome":"refused"}\n')
        os.chmod(sealed.audit_log, 0o666)

    monkeypatch.setattr(audit_rotate.os, "rename", rename_then_writer_creates)
    rotate(sealed, DAY)
    assert sealed.audit_log.read_text() == '{"outcome":"refused"}\n'
    assert stat.S_IMODE(os.lstat(sealed.audit_log).st_mode) == 0o640
    assert attr.append_only(sealed.audit_log)


def test_rotate_keeps_12_archives(sealed, attr, monkeypatch) -> None:
    olds = []
    for month in range(1, 13):
        archive = sealed.logs / f"audit.jsonl.2025-{month:02d}-01"
        archive.write_text("old\n")
        attr.flags[os.lstat(archive).st_ino] = audit_seal.FS_APPEND_FL
        olds.append(archive)
    unrelated = sealed.logs / "audit.jsonl.notes"
    unrelated.write_text("kept\n")
    cleared: list[int] = []
    real_unlink = os.unlink

    def unlink(path, *a, **k):
        if os.fstat(k["dir_fd"]).st_ino == sealed.logs.stat().st_ino:
            full = sealed.logs / path
            assert not attr.append_only(full), f"{full} unlinked while append-only"
            cleared.append(1)
        real_unlink(path, *a, **k)

    monkeypatch.setattr(audit_rotate.os, "unlink", unlink)
    rotate(sealed, DAY)
    archives = sorted(p.name for p in sealed.logs.glob("audit.jsonl.2*"))
    assert len(archives) == AUDIT_ARCHIVES_KEPT == 12
    assert archives[0] == "audit.jsonl.2025-02-01" and archives[-1] == "audit.jsonl.2026-12-01"
    assert not olds[0].exists() and cleared == [1]
    assert unrelated.exists()


def test_planted_future_names_do_not_push_real_archives_out(sealed, attr) -> None:
    """deploy writes logs/ but cannot delete a sealed archive. Names dated
    after the rotation's day are none it made: they are not counted among
    the archives kept, so root deletes no real archive for them."""
    real = sealed.logs / "audit.jsonl.2026-11-01"
    real.write_text("old\n")
    attr.flags[os.lstat(real).st_ino] = audit_seal.FS_APPEND_FL
    planted = [sealed.logs / f"audit.jsonl.2027-{m:02d}-01" for m in range(1, 13)]
    planted.append(sealed.logs / "audit.jsonl.2026-02-30")
    for name in planted:
        name.write_text("planted\n")
    rotate(sealed, DAY)
    assert real.exists() and (sealed.logs / "audit.jsonl.2026-12-01").exists()
    assert all(p.exists() for p in planted)


def test_rotate_of_an_empty_log_does_nothing(paths, attr) -> None:
    seal(paths)
    ino = os.lstat(paths.audit_log).st_ino
    assert rotate(paths, DAY).archive is None
    assert os.lstat(paths.audit_log).st_ino == ino and attr.append_only(paths.audit_log)
    assert list(paths.logs.glob("audit.jsonl.*")) == []


def test_rotate_refuses_an_archive_name_already_taken_before_touching_anything(sealed, attr) -> None:
    taken = sealed.logs / "audit.jsonl.2026-12-01"
    taken.write_text("")
    with pytest.raises(SealError, match="already exists") as excinfo:
        rotate(sealed, DAY)
    assert attr.append_only(sealed.audit_log)
    assert f"sudo mv {taken} {taken}.old" in excinfo.value.fix
    assert "_audit-seal" not in excinfo.value.fix
    assert not os.path.lexists(sealed.audit_rotating)


def _seal_as_rotation_did(attr, path) -> None:
    attr.flags[os.lstat(path).st_ino] = audit_seal.FS_APPEND_FL


def test_planted_past_dated_names_do_not_push_real_archives_out(sealed, attr) -> None:
    """deploy creates plain files in logs/ but cannot set the attribute.
    11 real sealed archives and 12 planted plain names dated between them
    and the rotation: only the sealed ones count, so none is deleted, and
    the planted ones are reported, not deleted."""
    real = [sealed.logs / f"audit.jsonl.2026-{m:02d}-01" for m in range(1, 12)]
    for archive in real:
        archive.write_text("old\n")
        _seal_as_rotation_did(attr, archive)
    planted = [sealed.logs / f"audit.jsonl.2026-11-{d:02d}" for d in range(2, 14)]
    for name in planted:
        name.write_text("forged\n")
    rotation = rotate(sealed, DAY)
    assert all(a.exists() for a in real) and all(p.exists() for p in planted)
    assert len(rotation.look_alikes) == 12
    assert all("without the append-only attribute" in w for w in rotation.look_alikes)
    assert not any(attr.append_only(p) for p in planted)


def test_a_link_or_plain_file_past_the_kept_is_reported_not_deleted(sealed, attr,
                                                                    tmp_path) -> None:
    for month in range(1, 13):
        _seal_as_rotation_did(attr, _written(sealed.logs / f"audit.jsonl.2025-{month:02d}-01"))
    link = sealed.logs / "audit.jsonl.2024-01-01"
    link.symlink_to(tmp_path / "gone")
    plain = _written(sealed.logs / "audit.jsonl.2023-01-01")
    rotation = rotate(sealed, DAY)
    assert os.path.islink(link) and plain.exists()
    assert [w for w in rotation.look_alikes if f"sudo rm {link}" in w]
    assert [w for w in rotation.look_alikes if f"sudo rm {plain}" in w]
    assert not os.path.exists(sealed.logs / "audit.jsonl.2025-01-01")   # the 13th real one


def _written(path):
    path.write_text("old\n")
    return path


def test_a_failed_seal_of_the_archive_is_finished_by_the_seal_and_only_it(
        sealed, attr) -> None:
    """Step 3 fails after the move: the marker still names the archive, by
    its file identity, so _audit-seal (the fix) seals that archive and no
    plain look-alike, then drops the marker."""
    planted = _written(sealed.logs / "audit.jsonl.2026-11-15")
    real_set = audit_seal.set_append_only

    def fail_on_archive(fd, on, *, where):
        if on and where.name == "audit.jsonl.2026-12-01":
            raise SealError(f"cannot set the append-only attribute of {where} (EIO)")
        real_set(fd, on, where=where)

    with patch.object(audit_rotate, "set_append_only", fail_on_archive), \
            pytest.raises(SealError, match="step 3"):
        rotate(sealed, DAY)
    archive = sealed.logs / "audit.jsonl.2026-12-01"
    assert not attr.append_only(archive) and os.path.lexists(sealed.audit_rotating)
    [look_alike] = seal(sealed)
    assert attr.append_only(archive) and not attr.append_only(planted)
    assert str(planted) in look_alike
    assert not os.path.lexists(sealed.audit_rotating)


def test_a_plain_file_under_the_marker_name_but_not_the_moved_log_is_not_sealed(
        sealed, attr) -> None:
    """The marker names the archive with the moved log's identity: a file
    deploy put under that name (another inode) is a look-alike."""
    fd = os.open(sealed.audit_log, os.O_RDONLY)
    try:
        audit_seal.mark_rotating(sealed, "audit.jsonl.2026-12-01", fd)
    finally:
        os.close(fd)
    forged = _written(sealed.logs / "audit.jsonl.2026-12-01")
    [look_alike] = seal(sealed)
    assert not attr.append_only(forged) and str(forged) in look_alike


def test_health_warns_while_a_rotation_has_the_log_moved_aside(sealed, attr, monkeypatch) -> None:
    """A health tick between the move and the new log must not error: in
    probation an error rolls the upgrade back."""
    from boxmunge.health_checks.audit_log import check_audit_log
    seen = []
    real_rename = os.rename

    def rename_then_health(src, dst, *a, **k):
        real_rename(src, dst, *a, **k)
        if str(src) == sealed.audit_log.name:   # renamed beneath logs/'s descriptor
            seen.append(check_audit_log(sealed))

    monkeypatch.setattr(audit_rotate.os, "rename", rename_then_health)
    rotate(sealed, DAY)
    (during,) = seen
    assert (during.status, during.detail.split(":")[0]) == ("warn", "rotation in progress")
    assert not os.path.lexists(sealed.audit_rotating)
    assert check_audit_log(sealed).status == "ok"


def test_a_stale_rotation_marker_is_ignored(paths, attr) -> None:
    from boxmunge.health_checks.audit_log import check_audit_log
    paths.logs.mkdir(parents=True, exist_ok=True)
    (paths.logs / "x").write_text("")
    fd = os.open(paths.logs / "x", os.O_RDONLY)
    try:
        audit_seal.mark_rotating(paths, "audit.jsonl.2026-12-01", fd)
    finally:
        os.close(fd)
    old = audit_seal.time.time() - audit_seal.ROTATION_MARKER_FRESH_SECONDS - 1
    os.utime(paths.audit_rotating, (old, old))
    assert check_audit_log(paths).status == "error"   # the log is missing


def test_rotate_of_a_missing_log_names_the_seal(paths, attr) -> None:
    with pytest.raises(SealError, match="missing") as excinfo:
        rotate(paths, DAY)
    assert excinfo.value.fix == audit_seal.SEAL_FIX


def test_rotate_on_unsupported_host_rotates_without_attribute_steps(paths, attr,
                                                                  monkeypatch) -> None:
    attr.fail = errno.EOPNOTSUPP
    seal(paths)
    paths.audit_log.write_text("line\n")
    calls: list[int] = []
    real = attr.__call__
    attr.fail = None
    monkeypatch.setattr(audit_seal, "_ioctl", lambda *a: calls.append(1) or real(*a))
    assert rotate(paths, DAY).archive == "audit.jsonl.2026-12-01"
    assert calls == []
    assert (paths.logs / "audit.jsonl.2026-12-01").read_text() == "line\n"
    st = os.lstat(paths.audit_log)
    assert st.st_size == 0 and stat.S_IMODE(st.st_mode) == 0o640


def test_failed_rotation_alerts_the_fix(sealed, attr, monkeypatch, capsys) -> None:
    from boxmunge.commands import audit_cmd
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (sealed.root,))
    monkeypatch.setattr(audit_cmd, "running_as_root", lambda: True)
    sent: list[tuple[str, str, int]] = []
    monkeypatch.setattr(audit_cmd, "notify",
                        lambda paths, title, body, *, component, priority=0:
                        sent.append((title, body, priority)) or True)
    attr.fail_set = errno.EIO
    monkeypatch.setattr(sys, "argv", ["boxmunge-server", "_audit-rotate"])
    with pytest.raises(SystemExit) as excinfo:
        audit_cmd.cmd_audit_rotate([])
    assert excinfo.value.code == 1
    (title, body, priority), = sent
    assert priority == 1
    assert "step 1" in body and "sudo boxmunge-server _audit-seal" in body
    assert "sudo boxmunge-server _audit-seal" in capsys.readouterr().err
    logged = sealed.log_file.read_text()
    assert "audit" in logged and "_audit-seal" in logged


def test_rotation_warns_and_alerts_once_for_look_alikes(sealed, attr, monkeypatch,
                                                        capsys) -> None:
    from boxmunge.commands import audit_cmd
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (sealed.root,))
    monkeypatch.setattr(audit_cmd, "running_as_root", lambda: True)
    sent: list[tuple[str, str]] = []
    monkeypatch.setattr(audit_cmd, "notify", lambda _p, title, body, **kw: sent.append(
        (title, body)) or True)
    _written(sealed.logs / "audit.jsonl.2026-11-15")
    audit_cmd.cmd_audit_rotate([])
    [(title, body)] = sent
    assert title == "boxmunge: unexpected audit archive" and "audit.jsonl.2026-11-15" in body
    assert "WARNING" in capsys.readouterr().err


def test_the_marker_names_the_archive_by_size_too(sealed, attr) -> None:
    """A moved archive that changed size since the marker recorded it (deploy
    appended to it while it was unsealed) is not sealed as the rotation's:
    it is reported, with the chattr that restores the attribute."""
    real_set = audit_seal.set_append_only

    def fail_on_archive(fd, on, *, where):
        if on and where.name == "audit.jsonl.2026-12-01":
            raise SealError(f"cannot set the append-only attribute of {where} (EIO)")
        real_set(fd, on, where=where)

    with patch.object(audit_rotate, "set_append_only", fail_on_archive), \
            pytest.raises(SealError, match="step 3"):
        rotate(sealed, DAY)
    archive = sealed.logs / "audit.jsonl.2026-12-01"
    with open(archive, "a") as f:
        f.write('{"outcome":"forged"}\n')
    [look_alike] = seal(sealed)
    assert not attr.append_only(archive)
    assert f"sudo chattr +a {archive}" in look_alike


def test_a_plain_look_alike_may_be_a_real_archive_a_link_is_not(sealed, attr,
                                                                tmp_path) -> None:
    plain = _written(sealed.logs / "audit.jsonl.2026-11-15")
    link = sealed.logs / "audit.jsonl.2026-11-16"
    link.symlink_to(tmp_path / "gone")
    by_path = {p: w for w in rotate(sealed, DAY).look_alikes for p in (plain, link)
               if f" {p}" in w or w.startswith(str(p))}
    assert "lost the attribute in a copy or restore" in by_path[plain]
    assert f"sudo chattr +a {plain}" in by_path[plain]
    assert "It is not an archive; remove it" in by_path[link] and "chattr" not in by_path[link]


def test_the_warning_names_ten_look_alikes_and_counts_the_rest(sealed, attr, monkeypatch,
                                                               capsys) -> None:
    from boxmunge.commands import audit_cmd
    sent: list[str] = []
    monkeypatch.setattr(audit_cmd, "notify", lambda _p, _t, body, **kw: sent.append(body) or True)
    audit_cmd._warn_look_alikes(sealed, [f"look-alike {i}" for i in range(12)])
    [body] = sent
    assert body.startswith(f"12 name(s) in {sealed.logs}")
    assert "look-alike 9" in body and "look-alike 10" not in body and "and 2 more" in body


def _hook_on_first_clear(monkeypatch, sealed, act) -> None:
    """Run *act* (deploy-level code, as the same uid) the first time rotation
    clears the active log's attribute: the window ROOT-01 is about."""
    real_set = audit_seal.set_append_only
    done: list[int] = []

    def hooked(fd, on, *, where):
        real_set(fd, on, where=where)
        if not on and not done:
            done.append(1)
            act()

    monkeypatch.setattr(audit_rotate, "set_append_only", hooked)


def test_truncating_the_log_in_the_clear_window_refuses_and_alerts(
        sealed, attr, monkeypatch) -> None:
    from boxmunge.commands import audit_cmd
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (sealed.root,))
    monkeypatch.setattr(audit_cmd, "running_as_root", lambda: True)
    sent: list[str] = []
    monkeypatch.setattr(audit_cmd, "notify", lambda _p, title, body, **kw: sent.append(body) or True)
    _hook_on_first_clear(monkeypatch, sealed, lambda: os.truncate(sealed.audit_log, 0))
    with pytest.raises(SystemExit) as excinfo:
        audit_cmd.cmd_audit_rotate([])
    assert excinfo.value.code == 1
    [body] = sent
    assert "truncated or rewritten" in body
    assert "sudo boxmunge-server _audit-seal" in body and "refused until then" in body
    assert os.path.lexists(sealed.audit_rotating)


def test_rewriting_the_log_in_the_clear_window_is_refused(sealed, attr, monkeypatch) -> None:
    def rewrite():
        with open(sealed.audit_log, "r+b") as f:
            f.write(b'FORGED')
    _hook_on_first_clear(monkeypatch, sealed, rewrite)
    with pytest.raises(SealError, match="tampering"):
        rotate(sealed, DAY)


def test_a_line_appended_in_the_clear_window_is_not_tampering(sealed, attr, monkeypatch) -> None:
    def append():
        with open(sealed.audit_log, "a") as f:
            f.write('{"outcome":"late"}\n')
    _hook_on_first_clear(monkeypatch, sealed, append)
    assert rotate(sealed, DAY).archive == "audit.jsonl.2026-12-01"
    archive = sealed.logs / "audit.jsonl.2026-12-01"
    assert archive.read_text() == '{"outcome":"accepted"}\n{"outcome":"late"}\n'
    assert attr.append_only(archive)
