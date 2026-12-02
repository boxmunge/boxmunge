# SPDX-License-Identifier: Apache-2.0
"""Rotation binds what it checks to the files it acts on: a descriptor
another process holds on the log never reaches the archive or the new log,
the new log is made and sealed while logs/ is closed, and a name changed
under rotation fails it with the month's lines kept sealed."""
from __future__ import annotations

import os
import stat
from datetime import date

import pytest

from boxmunge.api import audit_rotate, audit_seal
from boxmunge.api.audit_rotate import rotate
from boxmunge.api.audit_seal import SealError, seal
from tests.api.fake_attr import install

DAY = date(2026, 12, 1)
LINE = '{"outcome":"accepted"}\n'


@pytest.fixture
def attr(monkeypatch):
    monkeypatch.setattr(audit_rotate, "SETTLE_SECONDS", 0)
    return install(monkeypatch)


@pytest.fixture
def sealed(paths, attr):
    seal(paths)
    with open(paths.audit_log, "a") as f:
        f.write(LINE)
    return paths


def _archive(paths):
    return paths.logs / "audit.jsonl.2026-12-01"


def _on_first_clear(monkeypatch, act) -> None:
    real_set = audit_seal.set_append_only
    done: list[int] = []

    def hooked(fd, on, *, where):
        real_set(fd, on, where=where)
        if not on and not done:
            done.append(1)
            act()

    monkeypatch.setattr(audit_rotate, "set_append_only", hooked)


@pytest.mark.parametrize("opened", ["before the rotation", "as the old log is cleared"])
def test_a_writable_descriptor_on_the_old_log_reaches_neither_archive_nor_new_log(
        sealed, attr, monkeypatch, opened) -> None:
    """The archive is root's own copy and the new log a new file, so writing
    through any descriptor on the old log changes neither."""
    held: list[int] = []

    def open_held():
        held.append(os.open(sealed.audit_log, os.O_RDWR))

    if opened == "before the rotation":
        open_held()
    else:
        _on_first_clear(monkeypatch, open_held)
    rotate(sealed, DAY)
    try:
        os.pwrite(held[0], b"FORGED", 0)
        os.write(held[0], b'{"outcome":"forged"}\n')
    finally:
        os.close(held[0])
    archive = _archive(sealed)
    assert archive.read_text() == LINE and attr.append_only(archive)
    assert sealed.audit_log.read_text() == "" and attr.append_only(sealed.audit_log)


def test_the_new_log_is_made_and_sealed_while_logs_is_closed(sealed, attr, monkeypatch) -> None:
    """No other user can look up a name in logs/ from before the new log
    exists until after it carries the attribute, so none can hold it open."""
    mode = stat.S_IMODE(os.lstat(sealed.logs).st_mode)
    seen: list[tuple[int, int]] = []
    real_own = audit_rotate.own_and_seal
    real_give_back = audit_seal._give_back

    def own(fd, where, *, attribute):
        st = os.lstat(sealed.logs)
        seen.append((st.st_uid, stat.S_IMODE(st.st_mode)))
        real_own(fd, where, attribute=attribute)

    def give_back(*a, **k):
        assert attr.append_only(sealed.audit_log)
        real_give_back(*a, **k)

    monkeypatch.setattr(audit_rotate, "own_and_seal", own)
    monkeypatch.setattr(audit_seal, "_give_back", give_back)
    rotate(sealed, DAY)
    assert seen == [(audit_seal._root_owner()[0], audit_seal.LOGS_CLOSED_MODE)]
    assert stat.S_IMODE(os.lstat(sealed.logs).st_mode) == mode


@pytest.mark.parametrize("change", ["replaced", "removed"])
def test_an_archive_name_changed_before_its_seal_fails_and_keeps_the_log(
        sealed, attr, monkeypatch, change) -> None:
    """The check is of the name, by device and inode, once the copy root
    made is sealed: a forged file in its place is refused and left unsealed,
    and the active log, never touched, keeps every line under its attribute."""
    ino = os.lstat(sealed.audit_log).st_ino
    archive = _archive(sealed)
    forged = sealed.logs / "forged"
    forged.write_text('{"outcome":"forged"}\n')
    real_set = audit_seal.set_append_only

    def swap_then_set(fd, on, *, where):
        if on and where == archive:
            if change == "replaced":
                os.replace(forged, archive)
            else:
                os.unlink(archive)
        real_set(fd, on, where=where)

    monkeypatch.setattr(audit_rotate, "set_append_only", swap_then_set)
    with pytest.raises(SealError, match="step 1.*tampering") as excinfo:
        rotate(sealed, DAY)
    assert f"sudo rm -f {archive}" in excinfo.value.fix
    assert excinfo.value.fix.endswith(audit_rotate.RERUN)
    st = os.lstat(sealed.audit_log)
    assert st.st_ino == ino and attr.append_only(sealed.audit_log)
    assert sealed.audit_log.read_text() == LINE
    if change == "replaced":
        assert archive.read_text() == '{"outcome":"forged"}\n'
        assert not attr.append_only(archive)
    else:
        assert not os.path.lexists(archive)
    assert not os.path.lexists(sealed.audit_rotating)


def test_an_active_name_changed_before_the_switch_fails_and_is_not_removed(
        sealed, attr, monkeypatch) -> None:
    """Before removing the old log, root checks the name is still the file
    it copied: anything else there is left as found, unsealed, and the
    month's lines are in the sealed archive."""
    forged = sealed.logs / "forged"
    forged.write_text('{"outcome":"forged"}\n')
    real_closed = audit_rotate.logs_closed

    def closed_after_a_swap(paths):
        os.replace(forged, sealed.audit_log)
        return real_closed(paths)

    monkeypatch.setattr(audit_rotate, "logs_closed", closed_after_a_swap)
    with pytest.raises(SealError, match="step 2.*tampering"):
        rotate(sealed, DAY)
    assert sealed.audit_log.read_text() == '{"outcome":"forged"}\n'
    assert not attr.append_only(sealed.audit_log)
    archive = _archive(sealed)
    assert archive.read_text() == LINE and attr.append_only(archive)
    assert not os.path.lexists(sealed.audit_logs_closed)


def test_logs_closed_by_a_killed_run_is_given_back_before_rotating(sealed, attr) -> None:
    mode = stat.S_IMODE(os.lstat(sealed.logs).st_mode)
    with audit_seal.logs_closed(sealed):
        record = sealed.audit_logs_closed.read_bytes()
    sealed.audit_logs_closed.write_bytes(record)   # as a run killed in the block left it
    os.chmod(sealed.logs, audit_seal.LOGS_CLOSED_MODE)
    rotate(sealed, DAY)
    assert stat.S_IMODE(os.lstat(sealed.logs).st_mode) == mode
    assert not os.path.lexists(sealed.audit_logs_closed)
