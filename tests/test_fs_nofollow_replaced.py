# SPDX-License-Identifier: Apache-2.0
"""A name atomically replaced between open and fstat is not tampering."""

import errno
import os
from pathlib import Path

import pytest

from boxmunge import fs_nofollow
from boxmunge.fs_nofollow import NotPlainFileError, read_text_nofollow


def _replace_after_open(monkeypatch, path: Path, times: int) -> list[int]:
    """Make the next ``times`` opens of ``path`` race a writer's atomic replace."""
    real, calls = fs_nofollow._openat, []

    def racing(name, flags, mode, dir_fd):
        fd = real(name, flags, mode, dir_fd)
        if len(calls) < times:
            tmp = path.with_name("tmp")
            tmp.write_text(f"new{len(calls)}")
            os.replace(tmp, path)
        calls.append(fd)
        return fd

    monkeypatch.setattr(fs_nofollow, "_openat", racing)
    return calls


def test_old_inode_has_no_links_after_replace(tmp_path) -> None:
    f = tmp_path / "s.json"
    f.write_text("old")
    fd = os.open(f, os.O_RDONLY)
    (tmp_path / "t").write_text("new")
    os.replace(tmp_path / "t", f)
    assert os.fstat(fd).st_nlink == 0
    os.close(fd)


def test_a_replace_during_open_reads_the_new_file(tmp_path, monkeypatch) -> None:
    f = tmp_path / "s.json"
    f.write_text("old")
    calls = _replace_after_open(monkeypatch, f, times=1)
    assert read_text_nofollow(f) == "new0"
    assert len(calls) == 2


def test_endless_replacement_is_an_error_that_is_not_tampering(tmp_path, monkeypatch) -> None:
    f = tmp_path / "s.json"
    f.write_text("old")
    _replace_after_open(monkeypatch, f, times=99)
    with pytest.raises(OSError) as e:
        read_text_nofollow(f)
    assert not isinstance(e.value, NotPlainFileError) and e.value.errno == errno.EAGAIN


def test_a_hard_linked_file_is_still_refused(tmp_path) -> None:
    f = tmp_path / "s.json"
    f.write_text("x")
    os.link(f, tmp_path / "other")
    with pytest.raises(NotPlainFileError, match="2 links"):
        read_text_nofollow(f)
