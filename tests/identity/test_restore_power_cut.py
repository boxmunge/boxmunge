# SPDX-License-Identifier: Apache-2.0
"""Placing a store when the box loses power half-way: each cut is a child process that dies
without any cleanup, then the boot's start, then the restore again."""
import os
import signal

import pytest

from boxmunge.commands.identity_restore import Refused
from boxmunge.identity import host_paths, idp_heal, maintenance, service
from boxmunge.identity.admin_client import AdminClient
from boxmunge.identity.finalise_record import unfinished
from boxmunge.identity.idp_runtime import HostRuntime, PlaceError
from boxmunge.identity.root_dir import RootDir
from boxmunge.state import StateError
from tests.identity.backup_box import IdentityBox
from tests.identity.backup_fakes import FakeRuntime
from tests.identity.test_identity_restore import Run, _snapshot
from tests.identity.test_reconcile import manifest

# The child only runs the restore and dies; the workers' threads are never waited for in it.
pytestmark = pytest.mark.filterwarnings("ignore:This process .* is multi-threaded:DeprecationWarning")
SIDES = ("", "-wal", "-shm", "-journal")


@pytest.fixture
def ibox(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    box.deploy("shop", manifest("shop"))
    return box


class DiskRuntime(FakeRuntime):
    """The fake containers, with the store really placed on the disk."""

    def __init__(self, box):
        super().__init__(box.fake)
        self.host = HostRuntime(box.paths)

    def place_snapshot(self, realm_id, plain_fd, before_replace):
        self.host.place_snapshot(realm_id, plain_fd, before_replace)
        os.lseek(plain_fd, 0, os.SEEK_SET)
        super().place_snapshot(realm_id, plain_fd, lambda: None)


def _old_store(ibox):
    stores = host_paths.realm_stores_dir(ibox.paths)
    store = stores / f"{ibox.fake.realms['shop'].realm_id}.sqlite"
    for side in SIDES:
        (stores / f"{store.name}{side}").write_bytes(b"old" + side.encode())
    return store


def _files(store):
    return sorted(p.name.removeprefix(store.name) for p in store.parent.iterdir() if p.name.startswith(store.name))


def _die(*_a, **_k):
    os._exit(9)


def _cut_before_the_mark(mp):
    mp.setattr(maintenance, "mark_left_stopped", _die)


def _cut_after_the_mark(mp):
    mark = maintenance.mark_left_stopped
    mp.setattr(maintenance, "mark_left_stopped", lambda *a, **k: (mark(*a, **k), _die()))


def _cut_after_the_removals(mp):
    mp.setattr(os, "rename", _die_on_store(os.rename))


def _die_on_store(rename):
    return lambda src, dst, **k: _die() if str(dst).endswith(".sqlite") else rename(src, dst, **k)


def _cut_after_the_rename(mp):
    mp.setattr(FakeRuntime, "start", _die)


def _restore_until_the_cut(ibox, snap, cut, monkeypatch):
    pid = os.fork()
    if pid == 0:
        signal.alarm(60)        # a child that hangs ends with the wrong status instead
        try:
            cut(monkeypatch)
            Run(ibox, runtime=DiskRuntime(ibox))("shop", snap, "--yes")
        finally:
            os._exit(0)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9


@pytest.mark.parametrize("cut, marked, left", [
    (_cut_before_the_mark, False, ["", "-journal", "-shm", "-wal"]),
    (_cut_after_the_mark, True, ["", "-journal", "-shm", "-wal"]),
    (_cut_after_the_removals, True, [""]),
    (_cut_after_the_rename, True, [""]),
])
def test_after_a_cut_the_boot_starts_only_a_whole_store_and_a_rerun_completes(ibox, monkeypatch, cut, marked, left):
    snap, store = _snapshot(ibox), _old_store(ibox)
    placed = cut is _cut_after_the_rename
    _restore_until_the_cut(ibox, snap, cut, monkeypatch)
    assert _files(store) == left and (store.read_bytes() == b"old") is not placed

    prepared, heals = [], []
    with monkeypatch.context() as mp:
        mp.setattr(service, "_start", lambda paths, *a: prepared.append(paths) or _stop_here())
        with pytest.raises(service.ServiceError) as refused:                     # the boot's unit start
            service.start(ibox.paths)
        mp.setattr(idp_heal, "log_warning", lambda *a, **k: None)
        idp_heal.heal(ibox.paths, statuses=lambda: dict.fromkeys(host_paths.CONTAINERS, "exited"),
                      systemctl=lambda *a: heals.append(a) or _done(a))
    assert bool(prepared) is not marked                                           # the old pair is whole: it starts
    assert any(a[0] == "restart" for a in heals) is not marked
    if marked:
        text = str(refused.value)
        assert "the box restarted, for example" in text and "every realm on this box stays paused" in text
        assert f"Run the restore again (it works with the service stopped and places everything again): " \
               f"sudo boxmunge-server identity restore shop {snap}" in text

    run = Run(ibox, runtime=DiskRuntime(ibox))
    assert run("shop", snap, "--yes") == 0
    assert run.runtime.calls[:3] == ["stop", "place_snapshot", "start"]
    assert ("resume_unit" in run.runtime.calls) is marked
    assert _files(store) == [""] and not store.read_bytes().startswith(b"old")
    assert [p.name for p in store.parent.iterdir() if p.name.endswith(".tmp")] == []
    assert maintenance.left_stopped(ibox.paths) is None


def test_the_same_snapshot_over_its_own_interrupted_finalise_never_meets_a_left_over_wal(ibox, monkeypatch):
    """Such a finalise resumes in place, so what it finds beside the store would become part of it."""
    snap, store = _snapshot(ibox), _old_store(ibox)
    call = AdminClient.call

    def _cut_in_finalise(mp):
        mp.setattr(AdminClient, "call", lambda self, op, args, **k: _die() if op == "restore.finalise"
                   else call(self, op, args, **k))
    _restore_until_the_cut(ibox, snap, _cut_in_finalise, monkeypatch)
    placed = store.read_bytes()
    assert maintenance.left_stopped(ibox.paths) is None and placed != b"old"      # the service started on it
    assert unfinished(ibox.store.root) == {"shop"}
    for side in SIDES[1:]:
        (store.parent / f"{store.name}{side}").write_bytes(b"left over")

    replaced, started = [], []
    rename, start = os.rename, FakeRuntime.start

    def watched(src, dst, **k):
        if str(dst).endswith(".sqlite"):
            replaced.append([s for s in _files(store) if s in SIDES])
        return rename(src, dst, **k)
    monkeypatch.setattr(os, "rename", watched)
    monkeypatch.setattr(FakeRuntime, "start", lambda self: (started.append(_files(store)), start(self))[1])
    assert Run(ibox, runtime=DiskRuntime(ibox))("shop", snap, "--yes") == 0
    assert replaced == [[""]] and started == [[""]] and store.read_bytes() == placed
    assert unfinished(ibox.store.root) == set()


def test_a_cut_right_after_the_start_already_says_the_restore_is_unfinished(ibox, monkeypatch):
    """The realm awaits finalise from here on, before any finalise is sent."""
    def _cut_after_the_start(mp):
        start = FakeRuntime.start
        mp.setattr(FakeRuntime, "start", lambda self: (start(self), _die()))
    snap = _snapshot(ibox)
    _old_store(ibox)
    _restore_until_the_cut(ibox, snap, _cut_after_the_start, monkeypatch)
    assert unfinished(ibox.store.root) == {"shop"}


def _stop_here():
    raise service.ServiceError("the test goes no further")


def _done(args):
    import subprocess
    return subprocess.CompletedProcess(args, 0, "active\n" if args[0] == "show" else "", "")


def test_the_old_store_goes_only_after_the_snapshot_and_the_mark_are_on_the_disk(ibox, monkeypatch):
    store, order = _old_store(ibox), []
    (store.parent / "new").write_bytes(b"snapshot")
    fsync, rename, remove = os.fsync, os.rename, RootDir.remove_name
    monkeypatch.setattr(os, "fsync", lambda fd: (fsync(fd), order.append("fsync"))[0])
    monkeypatch.setattr(os, "rename", lambda *a, **k: (rename(*a, **k), order.append("rename"))[0])
    monkeypatch.setattr(RootDir, "remove_name",
                        lambda self, name, **k: (remove(self, name, **k), order.append(name.rpartition("-")[2]))[0])
    fd = os.open(store.parent / "new", os.O_RDONLY)
    HostRuntime(ibox.paths).place_snapshot(store.name.removesuffix(".sqlite"), fd, lambda: order.append("mark"))
    os.close(fd)
    assert order == ["fsync", "mark", "fsync", "wal", "fsync", "shm", "fsync", "journal", "fsync", "rename", "fsync"]


def test_a_failed_removal_leaves_the_service_stopped_with_its_cause(ibox, monkeypatch):
    snap, store = _snapshot(ibox), _old_store(ibox)
    remove = RootDir.remove_name

    def fails(self, name, **k):
        if name.endswith("-shm"):
            raise OSError(5, "Input/output error")
        return remove(self, name, **k)
    monkeypatch.setattr(RootDir, "remove_name", fails)
    runtime = DiskRuntime(ibox)
    with pytest.raises(Refused, match="Input/output error"):
        Run(ibox, runtime=runtime)("shop", snap, "--yes")
    assert runtime.calls == ["stop"] and store.read_bytes() == b"old"
    assert "Input/output error" in maintenance.left_stopped(ibox.paths)["why"]


def test_a_mark_that_cannot_be_written_leaves_the_old_store_whole_and_starts_it(ibox, monkeypatch):
    snap, store = _snapshot(ibox), _old_store(ibox)

    def full(*_a, **_k):
        raise StateError("no space left")
    monkeypatch.setattr(maintenance, "mark_left_stopped", full)
    runtime = DiskRuntime(ibox)
    with pytest.raises(PlaceError, match="no space left") as raised:
        Run(ibox, runtime=runtime)("shop", snap, "--yes")
    assert raised.value.intact and runtime.calls == ["stop", "start"]
    assert _files(store) == ["", "-journal", "-shm", "-wal"] and store.read_bytes() == b"old"


def test_a_rerun_that_fails_early_never_starts_what_an_earlier_one_left_half_placed(ibox, monkeypatch):
    snap = _snapshot(ibox)
    _old_store(ibox)
    _restore_until_the_cut(ibox, snap, _cut_after_the_removals, monkeypatch)
    runtime = DiskRuntime(ibox)

    def full(*_a, **_k):
        raise PlaceError("disk full", intact=True)
    monkeypatch.setattr(runtime.host.__class__, "place_snapshot", full)
    with pytest.raises(Refused, match="an earlier restore of it had stopped half-way"):
        Run(ibox, runtime=runtime)("shop", snap, "--yes")
    assert runtime.calls == ["stop"] and maintenance.left_stopped(ibox.paths) is not None


def test_a_start_that_fails_after_placing_keeps_the_mark(ibox, monkeypatch):
    from boxmunge.identity.idp_runtime import IdpRuntimeError
    snap = _snapshot(ibox)

    def fails(self):
        raise IdpRuntimeError("admin did not become healthy")
    runtime = DiskRuntime(ibox)
    monkeypatch.setattr(FakeRuntime, "start", fails)
    with pytest.raises(Refused, match="is in place, but the identity service did not start on it"):
        Run(ibox, runtime=runtime)("shop", snap, "--yes")
    assert "admin did not become healthy" in maintenance.left_stopped(ibox.paths)["why"]
