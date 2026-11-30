"""Tar streams root reads but did not make are bounded (audit FILES-05).

A backup service's dump, or an image layer, can be a small compressed
archive of millions of tiny entries or a huge extended header. Reading it
must neither keep every entry in memory nor run without end.
"""
from __future__ import annotations

import gzip
import io
import lzma
import os
import tarfile
from pathlib import Path

import pytest

from boxmunge import tar_bounds
from boxmunge.restore_safety import RestoreError, verify_plaintext as _verify_fd
from boxmunge.tar_bounds import BoundedTarInfo, TarBoundsError, bounded_members
from boxmunge.userns.layers import LayerScanError, high_ids


def verify_plaintext(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        _verify_fd(fd)
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0  # left at the start for the restore
    finally:
        os.close(fd)


def _tar(n: int, *, name_len: int = 4, uid: int = 0) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for i in range(n):
            info = tarfile.TarInfo(f"{i:0{name_len}d}")
            info.uid = info.gid = uid
            tar.addfile(info, io.BytesIO(b""))
    return buf.getvalue()


def _open(data: bytes) -> tarfile.TarFile:
    return tarfile.open(fileobj=io.BytesIO(data), mode="r|*", tarinfo=BoundedTarInfo)


def test_entries_are_not_kept_while_walking() -> None:
    with _open(_tar(300)) as tar:
        held = [len(tar.members) for _ in bounded_members(tar)]
    assert len(held) == 300 and max(held) <= 1


def test_too_many_entries_refused(monkeypatch) -> None:
    monkeypatch.setattr(tar_bounds, "MAX_ENTRIES", 100)
    with _open(_tar(101)) as tar, pytest.raises(TarBoundsError, match="more than 100 entries"):
        for _ in bounded_members(tar):
            pass


def test_an_extended_header_too_large_is_refused_before_it_is_read(monkeypatch) -> None:
    monkeypatch.setattr(tar_bounds, "MAX_EXTENDED_HEADER_BYTES", 1000)
    with pytest.raises(TarBoundsError, match="extended"), _open(_tar(1, name_len=5000)) as tar:
        for _ in bounded_members(tar):
            pass


def test_extended_headers_in_all_are_bounded(monkeypatch) -> None:
    monkeypatch.setattr(tar_bounds, "MAX_EXTENDED_TOTAL_BYTES", 3000)
    with pytest.raises(TarBoundsError, match="in all"), _open(_tar(20, name_len=200)) as tar:
        for _ in bounded_members(tar):
            pass


class TestVerifyPlaintext:
    def test_too_many_entries_refuses_the_restore(self, tmp_path: Path, monkeypatch) -> None:
        monkeypatch.setattr(tar_bounds, "MAX_ENTRIES", 100)
        snap = tmp_path / "s.tar.xz"
        snap.write_bytes(lzma.compress(_tar(101)))
        with pytest.raises(RestoreError, match="more than 100 entries"):
            verify_plaintext(snap)

    @pytest.mark.parametrize("compress", [lambda b: b, lzma.compress],
                             ids=["plain", "xz"])
    def test_a_real_tar_still_verifies(self, tmp_path: Path, compress) -> None:
        snap = tmp_path / "s.tar"
        snap.write_bytes(compress(_tar(50)))
        verify_plaintext(snap)

    def test_a_huge_first_pax_header_is_refused_unread(self, tmp_path: Path) -> None:
        """tarfile.is_tarfile would read a first extended header whole."""
        header = tarfile.TarInfo("././@PaxHeader")
        header.type = tarfile.XHDTYPE
        header.size = 4 * 1024 ** 3   # claims 4 GiB; the file holds 1 KiB
        snap = tmp_path / "s.tar"
        snap.write_bytes(header.tobuf(format=tarfile.USTAR_FORMAT) + b"\0" * 1024)
        with pytest.raises(RestoreError, match="extended"):
            verify_plaintext(snap)

    def test_a_plain_sql_dump_is_not_a_tar(self, tmp_path: Path) -> None:
        snap = tmp_path / "s.sql"
        snap.write_bytes(b"-- SQL dump\nCREATE TABLE t();\n" * 50)
        verify_plaintext(snap)

    def test_a_truncated_tar_is_refused(self, tmp_path: Path) -> None:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("dump.sql")
            info.size = 100_000
            tar.addfile(info, io.BytesIO(b"x" * info.size))
        snap = tmp_path / "s.tar"
        snap.write_bytes(buf.getvalue()[:50_000])
        with pytest.raises(RestoreError, match="does not unpack"):
            verify_plaintext(snap)


def _save(layer: bytes) -> io.BytesIO:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("blobs/sha256/a")
        info.size = len(layer)
        tar.addfile(info, io.BytesIO(layer))
    buf.seek(0)
    return buf


class TestLayers:
    def test_a_layer_of_too_many_entries_is_refused(self, monkeypatch) -> None:
        monkeypatch.setattr(tar_bounds, "MAX_ENTRIES", 100)
        with pytest.raises(LayerScanError, match="more than 100 entries"):
            high_ids(_save(gzip.compress(_tar(101))))

    def test_found_ids_are_bounded(self) -> None:
        found = high_ids(_save(gzip.compress(_tar(300, uid=70000))))
        assert len(found) == 101
        assert found[-1] == "... and 200 more"


def test_docker_save_stderr_cannot_stall_the_scan(monkeypatch) -> None:
    """A save that fills stderr before stdout ends must not hang the scan."""
    import subprocess
    import sys

    from boxmunge.userns import layers
    script = ("import sys; sys.stderr.write('e' * (1 << 20)); sys.stderr.flush(); "
              "sys.stdout.buffer.write(b'\\0' * 1024); sys.exit(1)")
    real = subprocess.Popen
    monkeypatch.setattr(layers.subprocess, "Popen",
                        lambda argv, **kw: real([sys.executable, "-c", script], **kw))
    with pytest.raises(LayerScanError, match="docker save .* failed: e+$"):
        layers.image_high_ids("sha256:" + "a" * 64)
