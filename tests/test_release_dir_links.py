# SPDX-License-Identifier: Apache-2.0
"""Root's removals, renames and syncs under projects/<p>/.releases and
state/ never go through a link deploy swapped in for a directory on the
way. Each test points the directory at an "outside" tree holding files
with the names root would act on, as root sees it (`as_root`: only uid 0's
directories are trusted), and checks root refuses and the outside tree is
left exactly as it was."""
from __future__ import annotations

import os
import shutil
from collections.abc import Callable
from pathlib import Path

import pytest

from boxmunge import fileutil, fs_nofollow, fs_tree, image_pins, release, release_keep, user_drift
from boxmunge.paths import BoxPaths

P = "myapp"


@pytest.fixture
def as_root(monkeypatch) -> None:
    monkeypatch.setattr(fs_nofollow, "_trusted_dir",
                        lambda st: st.st_uid == 0 and not st.st_mode & 0o022)


@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(root=tmp_path / "bm")
    p.project_dir(P).mkdir(parents=True)
    p.state.mkdir(parents=True)
    return p


def _outside(tmp_path: Path) -> Path:
    """A tree with every name the calls below act on, to be left alone."""
    out = tmp_path / "outside"
    for d in ("previous", "previous.building", "superseded", "x.discarded", "tree"):
        (out / d).mkdir(parents=True)
        (out / d / "keep").write_text("keep")
    for f in ("previous.json", "superseded.json", "live.json", "install.json", f"{P}.json",
              f"{P}.user-drift.json", "a", ".tmp"):
        (out / f).write_text("keep")
    return out


def _snapshot(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): p.read_text() if p.is_file() else "<dir>"
            for p in sorted(root.rglob("*"))}


def _link(directory: Path, outside: Path) -> None:
    directory.parent.mkdir(parents=True, exist_ok=True)
    if directory.is_dir() and not directory.is_symlink():
        shutil.rmtree(directory)
    directory.symlink_to(outside)


def _releases_calls(paths: BoxPaths) -> list[tuple[str, Callable[[], object]]]:
    rel = paths.project_releases(P)
    return [
        ("discard_previous_release", lambda: release.discard_previous_release(paths, P)),
        ("discard_superseded", lambda: release_keep.discard_superseded(paths, P)),
        ("discard_dir", lambda: fileutil.discard_dir(rel / "previous")),
        ("discard_dir of debris", lambda: fileutil.discard_dir(rel / "x.discarded")),
        ("durable_rename", lambda: fileutil.durable_rename(rel / ".tmp", rel / "live.json")),
        ("durable_unlink", lambda: fileutil.durable_unlink(rel / "install.json")),
        ("durable_link", lambda: fileutil.durable_link(rel / "a", rel / "b")),
        ("durable_rename_dir", lambda: fileutil.durable_rename_dir(rel / "previous",
                                                                     rel / "moved")),
        ("sync_tree", lambda: fileutil.sync_tree(rel / "tree")),
        ("rmtree_nofollow", lambda: fs_tree.rmtree_nofollow(rel / "tree")),
        ("remove_nofollow", lambda: fs_tree.remove_nofollow(rel / "a")),
        ("rename_nofollow", lambda: fs_tree.rename_nofollow(rel / "a", rel / "c")),
        ("chmod_nofollow", lambda: fs_nofollow.chmod_nofollow(rel / "a", 0o666)),
    ]


@pytest.mark.parametrize("which", range(13))
def test_nothing_goes_through_a_linked_releases_directory(paths, tmp_path, as_root,
                                                          which) -> None:
    outside = _outside(tmp_path)
    before = _snapshot(outside)
    _link(paths.project_releases(P), outside)
    name, call = _releases_calls(paths)[which]
    with pytest.raises(OSError):
        call()
    assert _snapshot(outside) == before, name
    assert os.stat(outside / "a").st_mode & 0o777 != 0o666


def test_the_calls_work_on_a_real_directory(paths, tmp_path, as_root) -> None:
    """Guards the test above: with no link, each call does its work."""
    outside = _outside(tmp_path)
    releases = paths.project_releases(P)
    for _name, call in _releases_calls(paths):
        shutil.rmtree(releases, ignore_errors=True)
        shutil.copytree(outside, releases)
        call()


@pytest.mark.parametrize("clear", [
    lambda paths: image_pins.forget_pins(paths, P),
    lambda paths: user_drift.clear(paths, P, frozenset({"web"})),
], ids=["forget_pins", "user_drift.clear"])
def test_a_state_record_is_not_removed_through_a_linked_directory(paths, tmp_path, as_root,
                                                                  clear) -> None:
    """The review's case: state/image_pins linked to /etc/docker, a project
    named daemon, and root's forget_pins would have removed daemon.json."""
    outside = _outside(tmp_path)
    before = _snapshot(outside)
    _link(paths.state / "image_pins", outside)
    _link(paths.deploy_state, outside)
    with pytest.raises(Exception, match='Not a directory|Too many levels|symbolic link'):
        clear(paths)
    assert _snapshot(outside) == before


def test_a_directory_swapped_between_mkdir_and_open_is_not_handed_over(tmp_path,
                                                                        monkeypatch) -> None:
    """open_dir_path(create=) made a directory, but what it then opened is
    not that empty directory: refused, and nothing is chowned."""
    chowned: list[str] = []
    monkeypatch.setattr(fs_nofollow, "fchown_deploy", lambda fd, what: chowned.append(what))
    real_mkdir = os.mkdir

    def mkdir_then_fill(name, mode=0o777, *, dir_fd=None):
        real_mkdir(name, mode, dir_fd=dir_fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
        try:
            os.close(os.open("planted", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    monkeypatch.setattr(fs_nofollow.os, "mkdir", mkdir_then_fill)
    with pytest.raises(OSError, match="replaced between its mkdir and its open"):
        fs_nofollow.mkdir_p_deploy(tmp_path / "made")
    assert chowned == []
