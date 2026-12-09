"""Tests for boxmunge.backup — service resolution, encryption, decryption."""

import hashlib
import os
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace

import pytest
from unittest.mock import patch, MagicMock

from tests.fake_system_container import read_fd

from boxmunge.backup import (
    encrypt_to_temp,
    decrypt_file,
    decrypted_snapshot,
    resolve_backup_service,
    BackupError,
)


class TestResolveBackupService:
    """backup.service resolution — single source of truth shared by
    backup and restore. The old default of 'web' silently targeted a
    non-existent container for every project not named 'web'."""

    def test_explicit_service_wins(self) -> None:
        manifest = {
            "services": {"web": {}, "db": {}},
            "backup": {"service": "db"},
        }
        assert resolve_backup_service(manifest) == "db"

    def test_single_service_inferred(self) -> None:
        manifest = {"services": {"wwgs": {}}, "backup": {"type": "custom"}}
        assert resolve_backup_service(manifest) == "wwgs"

    def test_explicit_service_may_be_backend_absent_from_services(self) -> None:
        """A db backend often lives only in compose.yml, not the manifest
        services block (canary does exactly this). Resolution must not
        cross-check against services."""
        manifest = {
            "services": {"web": {}},
            "backup": {"service": "db"},
        }
        assert resolve_backup_service(manifest) == "db"

    def test_ambiguous_multi_service_raises(self) -> None:
        manifest = {
            "services": {"web": {}, "worker": {}},
            "backup": {"type": "custom"},
        }
        with pytest.raises(BackupError, match="backup.service is not set"):
            resolve_backup_service(manifest)

# Dummy age identity file content for tests
RECIPIENT = "age1test000000000000000000000000000000000000000000000000000qkzsl7"
AGE_IDENTITY = (
    "# created: 2026-01-01T00:00:00Z\n"
    f"# public key: {RECIPIENT}\n"
    "AGE-SECRET-KEY-1TEST000000000000000000000000000000000000000000000000000000\n"
)


class TestEncryptFile:
    def test_encrypt_pipes_age_through_descriptors(self, paths, system_container) -> None:
        paths.backup_key.write_text(AGE_IDENTITY)
        bdir = paths.project_backups("myapp")
        bdir.mkdir(parents=True)
        input_file = bdir / ".dump-x.tar.gz"
        input_file.write_bytes(b"fake archive data here")
        seen = {}

        def age(cmd, stdin=None, stdout=None):
            seen["input"] = read_fd(stdin)
            os.write(stdout, b"ciphertext")
            return subprocess.CompletedProcess(cmd, 0)
        system_container.handler = age

        encrypted = encrypt_to_temp(input_file, bdir, paths)
        temp = encrypted.path

        [cmd] = system_container.calls
        assert cmd == ["age", "--encrypt", "-r", RECIPIENT]  # no path at all
        assert seen["input"] == b"fake archive data here"
        # Not published: the temp, named as the backup signer accepts, waits
        # for its signature (snapshot_publish).
        assert re.fullmatch(r"\.encrypt-[0-9a-f]{12}\.tmp", temp.name)
        assert temp.read_bytes() == b"ciphertext"
        assert (encrypted.sha256, encrypted.size) == (
            hashlib.sha256(b"ciphertext").hexdigest(), len(b"ciphertext"))
        assert sorted(f.name for f in bdir.iterdir()) == sorted([".dump-x.tar.gz", temp.name])

    def test_encrypt_raises_on_missing_key(self, paths) -> None:
        input_file = paths.projects / "data.tar.gz"
        input_file.write_bytes(b"data")
        with pytest.raises(FileNotFoundError, match="key"):
            encrypt_to_temp(input_file, paths.projects, paths)


class TestNoHostFallback:
    """D-08/C-20: when the system container is missing, age must not run on
    the host. The old code silently ran host age, which is how the v0.9.16
    /tmp decrypt bug passed every test."""

    @pytest.fixture
    def no_container(self, paths, monkeypatch):
        import boxmunge.system_container as sc
        monkeypatch.setattr(sc, "_inspect", lambda name: None)
        paths.backup_key.write_text(AGE_IDENTITY)
        bdir = paths.project_backups("myapp")
        bdir.mkdir(parents=True)
        return bdir

    def test_encrypt_fails_loudly_and_leaves_no_temp(self, paths, no_container) -> None:
        dump = no_container / ".dump-x.tar.gz"
        dump.write_bytes(b"x")
        with patch("subprocess.run") as host_run:
            with pytest.raises(BackupError, match="does not exist.*up -d --build"):
                encrypt_to_temp(dump, no_container, paths)
        host_run.assert_not_called()
        assert sorted(f.name for f in no_container.iterdir()) == [".dump-x.tar.gz"]

    def test_decrypt_fails_loudly(self, paths, no_container) -> None:
        snap = no_container / "myapp-1.tar.gz.age"
        snap.write_bytes(b"x")
        with patch("subprocess.run") as host_run:
            with pytest.raises(BackupError, match="never fall back to host tools"), \
                    tempfile.TemporaryFile() as out, open(snap, "rb") as inp:
                decrypt_file(inp.fileno(), out.fileno(), paths)
        host_run.assert_not_called()


class TestChownForSystemContainer:
    """Temp files age reads or writes must belong to the platform user that
    the system container runs as: the owner of the projects directory (C-12).

    The old helper copied the *immediate directory's* owner, which cannot help
    when that directory is root-owned (self-test or an upgrade run as root
    creates the project tree as root). mkstemp's 0600 mode is unchanged.
    """

    def _stat_with(self, uid: int, gid: int):
        m = MagicMock()
        m.st_uid, m.st_gid = uid, gid
        return m

    def _chown_calls(self, paths, target, owners):
        from boxmunge import backup
        calls = []
        def owner(p, *, dir_fd=None, **_):
            # The target is stat'd and chowned by name beneath its directory.
            return self._stat_with(*owners.get(str(target if dir_fd is not None else p),
                                               (0, 0)))

        def chown(p, u, g, *, dir_fd=None, follow_symlinks=True):
            assert follow_symlinks is False, "a swapped-in symlink must not be followed"
            assert dir_fd is not None, "chowned beneath its directory's descriptor"
            calls.append((str(target), u, g))
        with patch("boxmunge.backup.os.stat", side_effect=owner), \
             patch("boxmunge.backup.os.lstat", side_effect=owner), \
             patch("boxmunge.backup.os.chown", side_effect=chown):
            backup.chown_for_system_container(target, paths)
        return calls

    def test_root_owned_tree_temp_goes_to_projects_owner(self, paths) -> None:
        bdir = paths.project_backups("boxmunge-selftest")
        bdir.mkdir(parents=True)
        f = bdir / ".dump-x.tar.gz"
        f.write_text("x")
        # projects/ is deploy (1000); the root-created backups dir and temp are 0:0
        calls = self._chown_calls(paths, f, {str(paths.projects): (1000, 1000)})
        assert calls == [(str(f), 1000, 1000)]

    def test_no_chown_when_already_owned_by_platform_user(self, paths) -> None:
        f = paths.projects / ".dump-y.tar.gz"
        f.write_text("y")
        calls = self._chown_calls(paths, f, {str(paths.projects): (1000, 1000),
                                             str(f): (1000, 1000)})
        assert calls == []


class TestDecryptFile:
    def test_decrypt_pipes_age_through_descriptors(self, paths, system_container) -> None:
        bdir = paths.project_backups("myapp")
        bdir.mkdir(parents=True)
        input_file = bdir / "myapp-1.tar.gz.age"
        input_file.write_bytes(b"encrypted data")

        with tempfile.TemporaryFile() as out, open(input_file, "rb") as inp:
            decrypt_file(inp.fileno(), out.fileno(), paths)
            out.seek(0)
            assert out.read() == b"plaintext snapshot"

        [cmd] = system_container.calls
        assert cmd == ["age", "--decrypt", "-i", "/config/backup.key"]


class TestDecryptedSnapshot:
    """The plaintext is an unnamed file outside every project (P2-1). age
    reads the verified snapshot's descriptor (snapshot_trust.open_verified)
    from its start, never a name."""

    @pytest.fixture
    def snap(self, paths, system_container):
        bdir = paths.project_backups("myapp")
        bdir.mkdir(parents=True)
        snap = bdir / "myapp-1.tar.gz.age"
        snap.write_bytes(b"x")
        return snap

    @pytest.fixture
    def verified(self, snap):
        with open(snap, "rb") as f:
            f.read()   # wherever the hash left it, age starts at 0
            yield SimpleNamespace(fd=f.fileno(), check_fed=lambda fed: None)

    def test_yields_the_plaintext_and_leaves_no_name(self, paths, snap, verified,
                                                     system_container) -> None:
        def age(cmd, stdin=None, stdout=None):
            assert read_fd(stdin) == b"x"   # the whole file, from its start
            os.write(stdout, b"plaintext snapshot")
            return subprocess.CompletedProcess(cmd, 0)
        system_container.handler = age
        with decrypted_snapshot(verified, paths) as fd:
            assert os.read(fd, 100) == b"plaintext snapshot"
            assert list(paths.restore_scratch.iterdir()) == []
            assert stat.S_IMODE(paths.restore_scratch.stat().st_mode) == 0o700
        assert sorted(f.name for f in snap.parent.iterdir()) == [snap.name]

    def test_a_swap_in_backups_during_decrypt_touches_nothing_outside(
            self, paths, snap, verified, system_container) -> None:
        """A container that could write backups/ plants links and a dir
        named like the old temp dir while age runs: the plaintext never
        goes near them, and nothing they point at changes."""
        victim_dir = paths.project_dir("victim")
        victim_dir.mkdir(parents=True)
        victim = victim_dir / "secrets.env"
        victim.write_bytes(b"VICTIM=1\n")

        def age_while_swapping(cmd, stdin=None, stdout=None):
            (snap.parent / ".restore-planted").symlink_to(victim_dir)
            (snap.parent / snap.stem).symlink_to(victim)
            read_fd(stdin)
            os.write(stdout, b"plaintext snapshot")
            return subprocess.CompletedProcess(cmd, 0)
        system_container.handler = age_while_swapping

        with decrypted_snapshot(verified, paths) as fd:
            assert os.read(fd, 100) == b"plaintext snapshot"
        assert victim.read_bytes() == b"VICTIM=1\n"
        assert sorted(f.name for f in victim_dir.iterdir()) == ["secrets.env"]


class TestSwappedNames:
    """FILES-01 defence in depth: a name in backups/ swapped for a link
    between steps makes the operation fail loudly, and nothing the link
    points at is read or written."""

    @pytest.fixture
    def bdir(self, paths, system_container):
        paths.backup_key.write_text(AGE_IDENTITY)
        bdir = paths.project_backups("myapp")
        bdir.mkdir(parents=True)
        return bdir

    @pytest.fixture
    def victim(self, paths):
        victim = paths.project_dir("victim") / "secrets.env"
        victim.parent.mkdir(parents=True)
        victim.write_bytes(b"VICTIM=1\n")
        return victim

    def test_dump_swapped_for_a_link_is_refused_before_age(self, paths, bdir, victim,
                                                           system_container) -> None:
        dump = bdir / ".dump-x.tar.gz"
        dump.symlink_to(victim)
        with pytest.raises(BackupError, match="link"):
            encrypt_to_temp(dump, bdir, paths)
        assert system_container.calls == []
        assert sorted(f.name for f in bdir.iterdir()) == [".dump-x.tar.gz"]
        assert victim.read_bytes() == b"VICTIM=1\n"

    def test_temp_swapped_for_a_link_while_age_runs(self, paths, bdir, victim,
                                                    system_container) -> None:
        dump = bdir / ".dump-x.tar.gz"
        dump.write_bytes(b"dump")

        def age_while_swapped(cmd, stdin=None, stdout=None):
            [tmp] = [f for f in bdir.iterdir() if f.name.startswith(".encrypt-")]
            tmp.unlink()
            tmp.symlink_to(victim)
            read_fd(stdin)
            os.write(stdout, b"ciphertext")
            return subprocess.CompletedProcess(cmd, 0)
        system_container.handler = age_while_swapped

        with pytest.raises(BackupError, match="replaced"):
            encrypt_to_temp(dump, bdir, paths)
        assert victim.read_bytes() == b"VICTIM=1\n"
        assert [f for f in bdir.iterdir() if f.name.startswith(".encrypt-")] == []

    # A snapshot swapped for a link is refused by snapshot_trust before age
    # runs: tests/test_snapshot_trust.py.
