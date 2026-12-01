# SPDX-License-Identifier: Apache-2.0
"""F05: create_stash reads each live input through one no-follow,
non-blocking open of a plain regular file, taking metadata and bytes from
that descriptor, bounded. An input deploy swaps after selection (for a
FIFO, a link, a hard link) or whose directory it swaps for a link is
refused loudly and promptly; a file that changes size mid-read fails the
stash rather than being captured torn. (#305, restoring a forged archive,
is a separate matter.)"""
from __future__ import annotations

import os
import shutil
import tarfile
from pathlib import Path

import pytest

from boxmunge import fs_walk, stash
from boxmunge.paths import BoxPaths
from boxmunge.stash import StashError, create_stash
from boxmunge.version import write_installed_version


@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(root=tmp_path / "bm")
    for d in ("config", "projects/app", "state/deploy", "stashes", "logs"):
        (p.root / d).mkdir(parents=True)
    p.config_file.write_text("hostname: test\n")
    write_installed_version(p, "0.2.0", "abc1234")
    (p.project_dir("app") / "project.env").write_text("A=1\n")
    (p.deploy_state / "app.json").write_text("{}")
    return p


@pytest.fixture
def victim(tmp_path) -> Path:
    v = tmp_path / "outside"
    v.mkdir()
    (v / "project.env").write_text("ROOT_SECRET=1\n")
    (v / "app.json").write_text("ROOT_SECRET")
    return v


def _after_selection(monkeypatch, swap) -> None:
    real = stash._stash_set

    def selected_then_swapped(paths):
        found = real(paths)
        swap()
        return found
    monkeypatch.setattr(stash, "_stash_set", selected_then_swapped)


@pytest.mark.parametrize("kind", ["fifo", "symlink", "hard link"])
def test_an_input_swapped_after_selection_is_refused(paths, victim, monkeypatch, kind) -> None:
    env = paths.project_dir("app") / "project.env"

    def swap() -> None:
        env.unlink()
        if kind == "fifo":
            os.mkfifo(env)
        elif kind == "symlink":
            env.symlink_to(victim / "project.env")
        else:
            os.link(victim / "project.env", env)
    _after_selection(monkeypatch, swap)
    with pytest.raises(StashError, match="Cannot stash .*project.env"):
        create_stash(paths)
    assert list(paths.stashes.iterdir()) == []   # nothing captured, nothing left


def test_an_input_directory_swapped_for_a_link_is_refused(paths, victim, monkeypatch) -> None:
    monkeypatch.setattr(fs_walk, "_trusted_dir",
                        lambda st: st.st_uid == 0 and not st.st_mode & 0o022)

    def swap() -> None:
        shutil.rmtree(paths.deploy_state)
        paths.deploy_state.symlink_to(victim)
    _after_selection(monkeypatch, swap)
    with pytest.raises(StashError, match="Cannot stash"):
        create_stash(paths)
    assert list(paths.stashes.iterdir()) == []   # nothing captured, nothing left


def test_an_input_that_changes_size_while_read_fails_the_stash(paths, monkeypatch) -> None:
    real = os.fstat

    def grown(fd):
        st = real(fd)
        if st.st_size == 4:   # project.env, "A=1\n", reported before it grew
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid,
                                   st.st_gid, 3, st.st_atime, st.st_mtime, st.st_ctime))
        return st
    monkeypatch.setattr(stash.os, "fstat", grown)
    with pytest.raises(StashError, match="size changed while it was read"):
        create_stash(paths)


def test_an_input_over_the_limit_fails_the_stash(paths, monkeypatch) -> None:
    monkeypatch.setattr(stash, "READ_LIMIT_BYTES", 3)
    with pytest.raises(StashError, match="over the 3-byte limit"):
        create_stash(paths)


def test_inputs_keep_their_bytes_mode_and_owner(paths) -> None:
    env = paths.project_dir("app") / "project.env"
    env.chmod(0o640)
    with tarfile.open(create_stash(paths).path) as tar:
        m = tar.getmember("projects/app/project.env")
        assert tar.extractfile(m).read() == b"A=1\n"
        assert (m.mode, m.uid) == (0o640, os.getuid())
