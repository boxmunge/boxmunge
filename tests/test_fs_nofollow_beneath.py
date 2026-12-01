"""Walks that follow no link at any depth (fs_walk.open_dir_beneath,
open_resolved_nofollow). O_NOFOLLOW on a path checks its last component
only; these walk one component at a time from a directory descriptor."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from boxmunge.fs_nofollow import open_resolved_nofollow
from boxmunge.fs_walk import open_dir_beneath


def test_a_real_path_opens(tmp_path: Path) -> None:
    (tmp_path / "a" / "b").mkdir(parents=True)
    (tmp_path / "a" / "b" / "f").write_text("x")
    fd = open_resolved_nofollow(Path(os.path.realpath(tmp_path / "a" / "b" / "f")), os.O_RDONLY)
    with os.fdopen(fd) as f:
        assert f.read() == "x"


def test_a_link_in_the_middle_is_refused(tmp_path: Path) -> None:
    real = Path(os.path.realpath(tmp_path))
    (real / "elsewhere").mkdir()
    (real / "elsewhere" / "f").write_text("secret")
    (real / "a").symlink_to("elsewhere")
    with pytest.raises(OSError):
        open_resolved_nofollow(real / "a" / "f", os.O_RDONLY)
    with pytest.raises(OSError):
        open_dir_beneath(real, ["a"])


def test_a_final_link_is_refused(tmp_path: Path) -> None:
    real = Path(os.path.realpath(tmp_path))
    (real / "f").write_text("x")
    (real / "l").symlink_to("f")
    with pytest.raises(OSError, match="symlink"):
        open_resolved_nofollow(real / "l", os.O_RDONLY)


@pytest.mark.parametrize("parts", [[".."], ["a", ".."], [""], ["a/b"]])
def test_parts_must_be_plain_names(tmp_path: Path, parts: list[str]) -> None:
    (tmp_path / "a").mkdir()
    with pytest.raises(OSError):
        open_dir_beneath(tmp_path, parts)


def test_a_part_with_a_slash_does_not_skip_the_walk(tmp_path: Path) -> None:
    """``["a/b"]`` used to open t/a/b in one step, with O_NOFOLLOW on b
    only, so a link at a was followed."""
    real = Path(os.path.realpath(tmp_path))
    (real / "elsewhere" / "b").mkdir(parents=True)
    (real / "a").symlink_to("elsewhere")
    with pytest.raises(OSError):
        open_dir_beneath(real, ["a/b"])
