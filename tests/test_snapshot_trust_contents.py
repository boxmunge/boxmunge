# SPDX-License-Identifier: Apache-2.0
"""A snapshot's contents are hashed as age reads them (hashed_pipe), and its
plaintext is used only when what age was fed is, whole, the signed sha256
and size: a write through another handle after the signature check, even
mid-stream, is refused (Verified.check_fed)."""
from __future__ import annotations

import os
import subprocess

import pytest

from boxmunge.backup import decrypted_snapshot
from boxmunge.snapshot_trust import EXIT_REFUSED, SnapshotRefused, TrustOptions, open_verified
from tests.fake_system_container import FakeSystemContainer, read_fd
from tests.snapshot_signing_helpers import sign_snapshot, signing_box

P = "myapp"
OLD = f"{P}-2026-11-01T020000-0a1b2c3d-nightly.tar.gz.age"
NEW = f"{P}-2026-12-01T020000-1a2b3c4d-nightly.tar.gz.age"
MIB = 1 << 20


@pytest.fixture
def box(paths):
    signing_box(paths)
    paths.project_backups(P).mkdir(parents=True)
    paths.backup_key.write_text("AGE-SECRET-KEY-1TEST\n")
    paths.rclone_config_dir.mkdir()
    return paths


class Age:
    """age in the container: what it read; `midway` runs once it has read
    its first 64 KiB."""

    def __init__(self) -> None:
        self.read = b""
        self.midway = lambda: None

    def __call__(self, cmd, stdin=None, stdout=None):
        first = os.read(stdin, 64 * 1024)
        self.midway()
        self.read = first + read_fd(stdin)
        os.write(stdout, b"plaintext")
        return subprocess.CompletedProcess(cmd, 0)


@pytest.fixture
def age(box, monkeypatch):
    fake = Age()
    FakeSystemContainer(box, handler=fake).install(monkeypatch)
    return fake


def _snap(paths, name: str = NEW, data: bytes = b"ciphertext", **sign) -> None:
    (paths.project_backups(P) / name).write_bytes(data)
    sign_snapshot(paths, P, name, **sign)


def _overwrite(paths, name: str = NEW, at: int = 0, data: bytes = b"X") -> None:
    """A write in place through a second handle: same inode, same size."""
    with open(paths.project_backups(P) / name, "r+b") as f:
        f.seek(at)
        f.write(data)


def _restore(paths, name: str | None = NEW, before=lambda: None,
             options: TrustOptions = TrustOptions()) -> bytes:
    with open_verified(paths, P, name, options) as verified:
        before()
        with decrypted_snapshot(verified, paths) as fd:
            return os.read(fd, 100)


def test_the_signed_bytes_are_decrypted(box, age) -> None:
    _snap(box)
    assert _restore(box) == b"plaintext" and age.read == b"ciphertext"


def test_altered_contents_are_refused_and_the_plaintext_discarded(box, age) -> None:
    _snap(box)
    _overwrite(box)
    with pytest.raises(SnapshotRefused) as excinfo:
        _restore(box)
    assert (excinfo.value.reason, excinfo.value.exit_code) == ("digest-mismatch", EXIT_REFUSED)
    assert "No flag overrides this" in excinfo.value.fix
    assert list(box.restore_scratch.iterdir()) == []


def test_a_write_in_place_after_the_signature_check_is_refused(box, age) -> None:
    _snap(box)
    with pytest.raises(SnapshotRefused) as excinfo:
        _restore(box, before=lambda: _overwrite(box))
    assert excinfo.value.reason == "digest-mismatch"


def test_a_write_in_place_while_age_reads_is_refused(box, age) -> None:
    """The file is written past what age has read so far: age reads the
    forged tail, and that is what was hashed."""
    _snap(box, data=b"c" * (4 * MIB))
    age.midway = lambda: _overwrite(box, at=4 * MIB - 1)
    with pytest.raises(SnapshotRefused) as excinfo:
        _restore(box)
    assert excinfo.value.reason == "digest-mismatch"
    assert age.read.endswith(b"X")


def test_a_truncation_after_the_check_is_refused(box, age) -> None:
    _snap(box)
    with pytest.raises(SnapshotRefused) as excinfo:
        _restore(box, before=lambda: os.truncate(box.project_backups(P) / NEW, 4))
    assert excinfo.value.reason == "size-mismatch"


def test_a_pick_whose_contents_do_not_match_is_refused_not_replaced(box, age) -> None:
    _snap(box, OLD, b"old", created="2026-11-01T02:00:05Z")
    _snap(box, NEW, b"new")
    _overwrite(box, NEW)
    with pytest.raises(SnapshotRefused) as excinfo:
        _restore(box, None)
    assert excinfo.value.reason == "digest-mismatch"


def test_an_unsigned_snapshot_given_allow_unsigned_is_decrypted_as_it_is(box, age) -> None:
    (box.project_backups(P) / NEW).write_bytes(b"unsigned")
    assert _restore(box, options=TrustOptions(allow_unsigned=True)) == b"plaintext"
    assert age.read == b"unsigned"
