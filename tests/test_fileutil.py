"""Tests for boxmunge.fileutil — atomic writes and project locking."""

import logging
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge.fileutil import atomic_write_bytes, atomic_write_text
import threading

from boxmunge import fileutil
from boxmunge.fileutil import (
    LockError, LockWaitTimeout, project_lock, project_lock_wait,
)
from boxmunge.fs_nofollow import mkdir_p_deploy
from boxmunge.lock_file import LockFile


def open_shared_lockfile(path: Path) -> int:
    """The lock file's descriptor, as a LockFile opens it (its directory's
    descriptor is closed: these tests use only the file's)."""
    lock = LockFile(path)
    os.close(lock._dir)
    return lock.fd
from boxmunge.paths import BoxPaths


class TestOpenSharedLockfile:
    def test_creates_parent_dir(self, tmp_path: Path) -> None:
        lock = tmp_path / "deep" / "nested" / ".test.lock"
        fd = open_shared_lockfile(lock)
        try:
            assert lock.exists()
            assert lock.parent.is_dir()
        finally:
            os.close(fd)

    def test_file_mode_is_group_writable(self, tmp_path: Path) -> None:
        """Mode 0o660 so root and deploy group can both take the flock.

        Regression: when root creates the lock first (e.g. upgrade shim),
        deploy was getting EACCES on subsequent flock attempts.
        """
        lock = tmp_path / ".group-writable.lock"
        fd = open_shared_lockfile(lock)
        try:
            mode = lock.stat().st_mode & 0o777
            assert mode & 0o060 == 0o060, f"mode {oct(mode)} is not group-writable"
            assert mode & 0o007 == 0, f"mode {oct(mode)} lets other users take the lock"
        finally:
            os.close(fd)

    def test_existing_file_chmodded_to_0o660(self, tmp_path: Path) -> None:
        """If a file exists at narrower perms (e.g. created by older code),
        the helper must widen it on next open so locks remain shareable."""
        lock = tmp_path / ".old.lock"
        lock.touch(mode=0o600)
        lock.chmod(0o644)  # world-readable, as earlier versions left them
        fd = open_shared_lockfile(lock)
        try:
            mode = lock.stat().st_mode & 0o777
            assert mode == 0o660, f"mode should have been set to 0o660, got {oct(mode)}"
        finally:
            os.close(fd)

    def test_returns_writable_fd(self, tmp_path: Path) -> None:
        lock = tmp_path / ".writable.lock"
        fd = open_shared_lockfile(lock)
        try:
            os.write(fd, b"x")  # would EBADF if read-only
            os.lseek(fd, 0, os.SEEK_SET)
            assert os.read(fd, 1) == b"x"
        finally:
            os.close(fd)


class TestMkdirPDeploy:
    """The mkdir -p variant that chowns each newly-created dir to deploy.

    Regression: a root-run code path created `<project>/security/` while
    the file inside was atomically chowned to deploy; later
    `security suppress` from the unprivileged deploy shell hit EACCES
    trying to mkstemp under the root-owned dir.
    """

    def test_creates_full_chain(self, tmp_path: Path) -> None:
        target = tmp_path / "a" / "b" / "c"
        mkdir_p_deploy(target)
        assert target.is_dir()
        assert (tmp_path / "a").is_dir()
        assert (tmp_path / "a" / "b").is_dir()

    def test_chowns_only_newly_created_dirs(self, tmp_path: Path) -> None:
        # tmp_path/a exists already; tmp_path/a/b and tmp_path/a/b/c are new.
        existing = tmp_path / "a"
        existing.mkdir()
        chowned: list[str] = []
        with patch(
            "boxmunge.fs_walk.fchown_deploy",
            side_effect=lambda fd, what: chowned.append(os.fstat(fd).st_ino),
        ), patch("boxmunge.fs_walk._deploy_owner", return_value=(os.getuid(), os.getgid())):
            mkdir_p_deploy(existing / "b" / "c")
        assert existing.stat().st_ino not in chowned, (
            "pre-existing dir must not be chowned"
        )
        assert chowned == [(existing / "b").stat().st_ino,
                           (existing / "b" / "c").stat().st_ino]

    def test_existing_target_is_noop(self, tmp_path: Path) -> None:
        target = tmp_path / "already-here"
        target.mkdir()
        chowned: list[str] = []
        with patch(
            "boxmunge.fs_walk.fchown_deploy",
            side_effect=lambda fd, what: chowned.append(what),
        ):
            mkdir_p_deploy(target)
        assert chowned == [], "nothing was created, nothing to chown"

    def test_race_loser_does_not_chown(self, tmp_path: Path) -> None:
        """If another process creates the dir between our failed open and
        our mkdir(), we must not chown — ownership belongs to the winner."""
        target = tmp_path / "race"
        chowned: list[str] = []
        real_mkdir = os.mkdir

        def racing_mkdir(name, mode=0o777, *, dir_fd=None):
            # Simulate another process winning: create the dir, then let
            # our mkdir raise FileExistsError as it would in production.
            real_mkdir(name, mode, dir_fd=dir_fd)
            raise FileExistsError

        with patch("boxmunge.fs_nofollow.os.mkdir", racing_mkdir), patch(
            "boxmunge.fs_walk.fchown_deploy",
            side_effect=lambda fd, what: chowned.append(what),
        ):
            mkdir_p_deploy(target)
        assert target.is_dir()
        assert chowned == []


def _fchown(target: Path, fchown_deploy) -> None:
    fd = os.open(target, os.O_RDONLY)
    try:
        fchown_deploy(fd, str(target))
    finally:
        os.close(fd)


class TestAtomicWriteText:
    def test_writes_content(self, tmp_path: Path) -> None:
        target = tmp_path / "test.txt"
        atomic_write_text(target, "hello world")
        assert target.read_text() == "hello world"

    def test_overwrites_existing(self, tmp_path: Path) -> None:
        target = tmp_path / "test.txt"
        target.write_text("old content")
        atomic_write_text(target, "new content")
        assert target.read_text() == "new content"

    def test_creates_parent_dirs(self, tmp_path: Path) -> None:
        target = tmp_path / "sub" / "dir" / "test.txt"
        atomic_write_text(target, "nested")
        assert target.read_text() == "nested"

    def test_no_temp_file_on_success(self, tmp_path: Path) -> None:
        target = tmp_path / "test.txt"
        atomic_write_text(target, "content")
        temps = list(tmp_path.glob(".*tmp"))
        assert temps == []

    def test_no_partial_write_on_error(self, tmp_path: Path) -> None:
        target = tmp_path / "test.txt"
        target.write_text("original")
        with patch("boxmunge.fileutil.os.fsync", side_effect=OSError("disk full")):
            with pytest.raises(OSError):
                atomic_write_text(target, "new content that should not appear")
        assert target.read_text() == "original"

    def test_temp_cleaned_up_on_error(self, tmp_path: Path) -> None:
        target = tmp_path / "test.txt"
        with patch("boxmunge.fileutil.os.fsync", side_effect=OSError("disk full")):
            with pytest.raises(OSError):
                atomic_write_text(target, "content")
        temps = list(tmp_path.glob(".*tmp"))
        assert temps == []


class TestAtomicWriteBytes:
    def test_writes_content(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        atomic_write_bytes(target, b"hello world")
        assert target.read_bytes() == b"hello world"

    def test_overwrites_existing(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        target.write_bytes(b"old content")
        atomic_write_bytes(target, b"new content")
        assert target.read_bytes() == b"new content"

    def test_creates_parent_dirs(self, tmp_path: Path) -> None:
        target = tmp_path / "sub" / "dir" / "test.bin"
        atomic_write_bytes(target, b"nested")
        assert target.read_bytes() == b"nested"

    def test_no_temp_file_on_success(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        atomic_write_bytes(target, b"content")
        temps = list(tmp_path.glob(".*tmp"))
        assert temps == []

    def test_no_partial_write_on_error(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        target.write_bytes(b"original")
        with patch("boxmunge.fileutil.os.fsync", side_effect=OSError("disk full")):
            with pytest.raises(OSError):
                atomic_write_bytes(target, b"new content that should not appear")
        assert target.read_bytes() == b"original"

    def test_temp_cleaned_up_on_error(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        with patch("boxmunge.fileutil.os.fsync", side_effect=OSError("disk full")):
            with pytest.raises(OSError):
                atomic_write_bytes(target, b"content")
        temps = list(tmp_path.glob(".*tmp"))
        assert temps == []

    def test_rename_failure_keeps_original(self, tmp_path: Path) -> None:
        """SIGKILL-equivalent: rename fails mid-write, original intact."""
        target = tmp_path / "test.bin"
        target.write_bytes(b"original")
        with patch("boxmunge.fileutil.os.rename", side_effect=OSError("simulated")):
            with pytest.raises(OSError):
                atomic_write_bytes(target, b"would-be-new")
        assert target.read_bytes() == b"original"
        temps = list(tmp_path.glob(".*tmp"))
        assert temps == []

    def test_mode_applied(self, tmp_path: Path) -> None:
        target = tmp_path / "test.bin"
        atomic_write_bytes(target, b"content", mode=0o600)
        assert (target.stat().st_mode & 0o777) == 0o600


class TestProjectLock:
    def test_acquires_and_releases(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        with project_lock("myapp", paths):
            lock_file = paths.project_lock_file("myapp")
            assert lock_file.exists()

    def test_blocks_concurrent_lock(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        with project_lock("myapp", paths):
            with pytest.raises(LockError, match="Another operation"):
                with project_lock("myapp", paths):
                    pass

    def test_different_projects_independent(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        with project_lock("app-a", paths):
            with project_lock("app-b", paths):
                pass  # should not raise

    def test_lock_file_persists_after_release(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        with project_lock("myapp", paths):
            pass
        assert paths.project_lock_file("myapp").exists()

    def test_reacquire_after_release(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        with project_lock("myapp", paths):
            pass
        with project_lock("myapp", paths):
            pass  # should not raise


class TestProjectLockWait:
    def _paths(self, tmp_path: Path) -> BoxPaths:
        paths = BoxPaths(root=tmp_path)
        paths.state.mkdir(parents=True, exist_ok=True)
        return paths

    def test_wait_succeeds_when_the_holder_releases(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
        monkeypatch.setattr(fileutil, "lock_holder", lambda _p: None)
        paths = self._paths(tmp_path)
        held, release = threading.Event(), threading.Event()

        def hold() -> None:
            with project_lock("myapp", paths):
                held.set()
                release.wait(5)

        t = threading.Thread(target=hold)
        t.start()
        held.wait(5)
        threading.Timer(0.1, release.set).start()
        with project_lock_wait("myapp", paths, timeout=5, on_wait=lambda _h: None):
            pass
        t.join()

    def test_wait_times_out_naming_the_holder(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
        monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 4242: boxmunge backup")
        paths = self._paths(tmp_path)
        with project_lock("myapp", paths):
            with pytest.raises(LockWaitTimeout, match="pid 4242: boxmunge backup") as e:
                with project_lock_wait("myapp", paths, timeout=0.05, on_wait=lambda _h: None):
                    pass
        assert isinstance(e.value, LockError)
        assert e.value.holder == "pid 4242: boxmunge backup"
        assert e.value.project == "myapp"
        assert e.value.waited_seconds >= 0.05

    def test_on_wait_called_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.01)
        monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 1")
        paths = self._paths(tmp_path)
        seen: list[str | None] = []
        with project_lock("myapp", paths):
            with pytest.raises(LockWaitTimeout):
                with project_lock_wait("myapp", paths, timeout=0.1, on_wait=seen.append):
                    pass
        assert seen == ["pid 1"]

    def test_lock_released_after_wait_block(self, tmp_path: Path) -> None:
        paths = self._paths(tmp_path)
        with project_lock_wait("myapp", paths, timeout=1, on_wait=lambda _h: None):
            pass
        with project_lock("myapp", paths):
            pass


class TestChownDeployErrorClass:
    """Audit I-NEW-1 / C-NEW-4: KeyError silent, OSError logs warning.

    The boxmunge logger sets propagate=False once it has been initialised
    by an earlier test, so caplog (which intercepts via the root logger)
    can't see records. These tests attach a temporary handler directly to
    the boxmunge logger to capture records reliably.
    """

    @staticmethod
    def _captured_records() -> tuple[logging.Handler, list]:
        import logging as _l
        records: list = []

        class _ListHandler(_l.Handler):
            def emit(self, record):  # type: ignore[override]
                records.append(record)

        h = _ListHandler(level=_l.WARNING)
        return h, records

    def test_no_deploy_user_silent(self, tmp_path: Path) -> None:
        import logging as _l
        from boxmunge.fs_walk import fchown_deploy
        target = tmp_path / "f"
        target.write_text("x")
        h, records = self._captured_records()
        _l.getLogger("boxmunge").addHandler(h)
        try:
            with patch("boxmunge.fs_nofollow.os.getuid", return_value=0), \
                 patch("boxmunge.fs_walk.pwd.getpwnam",
                       side_effect=KeyError("deploy")):
                _fchown(target, fchown_deploy)
        finally:
            _l.getLogger("boxmunge").removeHandler(h)
        assert records == []

    def test_oserror_logs_warning(self, tmp_path: Path) -> None:
        import logging as _l
        from boxmunge.fs_walk import fchown_deploy
        target = tmp_path / "f"
        target.write_text("x")

        class _PW:
            pw_uid = 1000
            pw_gid = 1000

        h, records = self._captured_records()
        _l.getLogger("boxmunge").addHandler(h)
        try:
            with patch("boxmunge.fs_nofollow.os.getuid", return_value=0), \
                 patch("boxmunge.fs_walk.pwd.getpwnam", return_value=_PW), \
                 patch("boxmunge.fs_walk.os.fchown",
                       side_effect=OSError("EPERM")):
                _fchown(target, fchown_deploy)
        finally:
            _l.getLogger("boxmunge").removeHandler(h)
        # OSError must surface in the boxmunge logger (forensic trail).
        assert len(records) == 1
        msg = records[0].getMessage()
        assert "chown" in msg.lower()
        assert "EPERM" in msg

    def test_non_root_silent_no_log(self, tmp_path: Path) -> None:
        import logging as _l
        from boxmunge.fs_walk import fchown_deploy
        target = tmp_path / "f"
        target.write_text("x")
        h, records = self._captured_records()
        _l.getLogger("boxmunge").addHandler(h)
        try:
            with patch("boxmunge.fs_nofollow.os.getuid", return_value=1000):
                _fchown(target, fchown_deploy)
        finally:
            _l.getLogger("boxmunge").removeHandler(h)
        assert records == []


class TestDurability:
    """A rename is atomic but not durable until its directory is synced: after
    a power cut the old file, or an empty new one, could come back."""

    def _record(self, events: list[str]):
        import stat
        real_fsync, real_rename = os.fsync, os.rename

        def fsync(fd: int) -> None:
            kind = "dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
            events.append(f"fsync-{kind}")
            real_fsync(fd)

        def rename(src, dst, **kw) -> None:
            events.append("rename")
            real_rename(src, dst, **kw)

        return (patch("boxmunge.fileutil.os.fsync", fsync),
                patch("boxmunge.fileutil.os.rename", rename))

    @pytest.mark.parametrize("write", [
        lambda p: atomic_write_text(p, "new"),
        lambda p: atomic_write_bytes(p, b"new"),
    ])
    def test_syncs_file_then_renames_then_syncs_directory(self, tmp_path: Path, write) -> None:
        target = tmp_path / "state.json"
        target.write_text("old")
        events: list[str] = []
        fsync_patch, rename_patch = self._record(events)
        with fsync_patch, rename_patch:
            write(target)
        assert events == ["fsync-file", "rename", "fsync-dir"]
        assert target.read_text() == "new"

    def test_durable_rename_syncs_a_file_written_elsewhere(self, tmp_path: Path) -> None:
        """The backup writer's temp is written by age in another container."""
        from boxmunge.fileutil import durable_rename
        tmp, target = tmp_path / ".enc.tmp", tmp_path / "backup.age"
        tmp.write_bytes(b"ciphertext")
        events: list[str] = []
        fsync_patch, rename_patch = self._record(events)
        with fsync_patch, rename_patch:
            durable_rename(tmp, target)
        assert events == ["fsync-file", "rename", "fsync-dir"]
        assert target.read_bytes() == b"ciphertext" and not tmp.exists()

    def test_durable_rename_says_when_only_the_directory_sync_failed(self, tmp_path: Path) -> None:
        """The rename is done: callers must be able to tell that from a failed rename."""
        from boxmunge.fileutil import RenamedNotSyncedError, durable_rename
        tmp, target = tmp_path / ".new.tmp", tmp_path / "data"
        tmp.write_bytes(b"new")
        target.write_bytes(b"old")
        real_fsync = os.fsync

        def fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(5, "EIO")
            real_fsync(fd)
        with patch("boxmunge.fileutil.os.fsync", fsync), \
                pytest.raises(RenamedNotSyncedError, match="renamed .* not synced") as caught:
            durable_rename(tmp, target)
        assert isinstance(caught.value, OSError)
        assert target.read_bytes() == b"new" and not tmp.exists()

    def test_durable_rename_failing_rename_is_a_plain_oserror(self, tmp_path: Path) -> None:
        from boxmunge.fileutil import RenamedNotSyncedError, durable_rename
        tmp = tmp_path / ".new.tmp"
        tmp.write_bytes(b"new")
        with patch("boxmunge.fileutil.os.rename", side_effect=OSError(18, "EXDEV")), \
                pytest.raises(OSError) as caught:
            durable_rename(tmp, tmp_path / "data")
        assert not isinstance(caught.value, RenamedNotSyncedError)

    def _record_link(self, events: list[str]):
        real_link, real_unlink = os.link, os.unlink

        def link(src, dst, **kw) -> None:
            events.append("link")
            real_link(src, dst, **kw)

        def unlink(path, **kw) -> None:
            events.append("unlink")
            real_unlink(path, **kw)

        return (patch("boxmunge.fileutil.os.link", link),
                patch("boxmunge.fileutil.os.unlink", unlink))

    def test_durable_link_syncs_the_destination_dir_after_linking(self, tmp_path: Path) -> None:
        from boxmunge.fileutil import durable_link
        src, dest = tmp_path / "a" / "rec.json", tmp_path / "b" / "rec.json"
        src.parent.mkdir()
        dest.parent.mkdir()
        src.write_text("x")
        events: list[str] = []
        fsync_patch, _ = self._record(events)
        link_patch, _ = self._record_link(events)
        with fsync_patch, link_patch:
            durable_link(src, dest)
        assert events == ["link", "fsync-dir"]
        assert os.path.samefile(src, dest)

    def test_durable_link_refuses_an_existing_destination(self, tmp_path: Path) -> None:
        from boxmunge.fileutil import durable_link
        src, dest = tmp_path / "src", tmp_path / "dest"
        src.write_text("new")
        dest.write_text("old")
        with pytest.raises(FileExistsError):
            durable_link(src, dest)
        assert dest.read_text() == "old"

    def test_durable_unlink_syncs_the_directory_after_unlinking(self, tmp_path: Path) -> None:
        from boxmunge.fileutil import durable_unlink
        target = tmp_path / "rec.json"
        target.write_text("x")
        events: list[str] = []
        fsync_patch, _ = self._record(events)
        _, unlink_patch = self._record_link(events)
        with fsync_patch, unlink_patch:
            durable_unlink(target)
        assert events == ["unlink", "fsync-dir"]
        assert not target.exists()

    def test_mode_and_owner_are_set_before_the_file_is_visible(self, tmp_path: Path) -> None:
        target = tmp_path / "secret.yml"
        seen: list[tuple[str, int]] = []
        real_rename = os.rename

        def rename(src, dst, **kw) -> None:
            seen.append(("rename", os.stat(src, dir_fd=kw.get("src_dir_fd")).st_mode & 0o777))
            real_rename(src, dst, **kw)

        with patch("boxmunge.fileutil.os.rename", rename), \
             patch("boxmunge.fileutil.fchown_deploy",
                   side_effect=lambda fd, what: seen.append(("chown", 0))):
            atomic_write_text(target, "k: v", mode=0o600)
        assert seen == [("chown", 0), ("rename", 0o600)]


class TestOpenRegularNofollow:
    """Root opening names in deploy-writable dirs must not be redirected."""

    @pytest.mark.parametrize("make", ["symlink", "hardlink", "fifo", "dir"])
    def test_refuses_anything_but_a_plain_file(self, tmp_path: Path, make: str) -> None:
        from boxmunge.fs_nofollow import open_regular_nofollow
        victim = tmp_path / "victim"
        victim.write_text("keep")
        name = tmp_path / "name"
        {"symlink": lambda: name.symlink_to(victim),
         "hardlink": lambda: os.link(victim, name),
         "fifo": lambda: os.mkfifo(name),
         "dir": lambda: name.mkdir()}[make]()
        with pytest.raises(OSError):
            os.close(open_regular_nofollow(name, os.O_RDONLY | os.O_NONBLOCK))
        assert victim.read_text() == "keep"

    def test_a_fifo_is_refused_without_blocking(self, tmp_path: Path) -> None:
        """No O_NONBLOCK from the caller: the open itself must not wait for
        a writer on a planted FIFO."""
        from boxmunge.fs_nofollow import open_regular_nofollow
        from tests.fifo_guard import raised_without_blocking
        fifo = tmp_path / "meta.json"
        os.mkfifo(fifo)
        err = raised_without_blocking(lambda: open_regular_nofollow(fifo, os.O_RDONLY), fifo)
        assert isinstance(err, OSError) and str(fifo) in str(err)

    def test_the_descriptor_it_returns_blocks(self, tmp_path: Path) -> None:
        import fcntl
        from boxmunge.fs_nofollow import open_regular_nofollow
        path = tmp_path / "f"
        path.write_text("x")
        fd = open_regular_nofollow(path, os.O_RDONLY)
        try:
            assert not fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
        finally:
            os.close(fd)

    def test_read_text_nofollow(self, tmp_path: Path) -> None:
        from boxmunge.fs_nofollow import read_text_nofollow
        from tests.fifo_guard import raised_without_blocking
        path = tmp_path / "f"
        path.write_text("text ✓\n")
        assert read_text_nofollow(path) == "text ✓\n"
        link = tmp_path / "link"
        link.symlink_to(path)
        with pytest.raises(OSError, match=str(link)):
            read_text_nofollow(link)
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        assert isinstance(raised_without_blocking(lambda: read_text_nofollow(fifo), fifo),
                          OSError)

    def test_lock_file_planted_as_symlink_is_refused(self, tmp_path: Path) -> None:
        victim = tmp_path / "victim"
        victim.write_text("keep")
        victim.chmod(0o600)
        lock = tmp_path / ".x.lock"
        lock.symlink_to(victim)
        with pytest.raises(OSError):
            open_shared_lockfile(lock)
        assert victim.stat().st_mode & 0o777 == 0o600

    def test_chmod_nofollow_refuses_a_symlink(self, tmp_path: Path) -> None:
        from boxmunge.fs_nofollow import chmod_nofollow
        victim = tmp_path / "victim"
        victim.write_text("x")
        victim.chmod(0o600)
        link = tmp_path / "link.sh"
        link.symlink_to(victim)
        with pytest.raises(OSError):
            chmod_nofollow(link, add=0o755)
        assert victim.stat().st_mode & 0o777 == 0o600

    @pytest.mark.parametrize("start", [0o000, 0o200])
    def test_chmod_nofollow_works_on_an_unreadable_file_of_ones_own(
            self, tmp_path: Path, start: int) -> None:
        from boxmunge.fs_nofollow import chmod_nofollow
        script = tmp_path / "smoke.sh"
        script.write_text("#!/bin/sh\n")
        script.chmod(start)
        chmod_nofollow(script, add=0o755)
        assert script.stat().st_mode & 0o777 == start | 0o755


class TestAtomicWriteBeneathTheDirectory:
    """atomic_write_bytes works relative to its directory's descriptor."""

    def test_a_temp_swapped_for_a_link_is_not_renamed_into_place(self, tmp_path: Path) -> None:
        victim = tmp_path / "victim"
        victim.write_text("keep")
        target = tmp_path / "state" / "x.json"
        target.parent.mkdir()

        def swap(fd: int, what: str) -> None:   # deploy, as root hands the temp over
            os.unlink(what)
            os.symlink(victim, what)

        with patch("boxmunge.fileutil.fchown_deploy", side_effect=swap), \
                pytest.raises(OSError, match="was replaced or removed while it was written"):
            atomic_write_text(target, "{}")
        assert not os.path.lexists(target) and victim.read_text() == "keep"
        assert list(target.parent.iterdir()) == []

    def test_the_directory_is_resolved_once(self, tmp_path: Path) -> None:
        """A directory renamed away mid-write takes the file with it: the
        rename lands in the directory first opened, never in a new one put
        at its name."""
        target = tmp_path / "state" / "x.json"
        target.parent.mkdir()
        moved = tmp_path / "moved"

        def move(fd: int, what: str) -> None:
            os.rename(target.parent, moved)
            target.parent.mkdir()

        with patch("boxmunge.fileutil.fchown_deploy", side_effect=move):
            atomic_write_text(target, "{}")
        assert (moved / "x.json").read_text() == "{}" and not target.exists()
