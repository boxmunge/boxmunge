# SPDX-License-Identifier: Apache-2.0
"""fs_walk.open_dir_path: a trusted link's target is walked component by
component under the same trust rule (F01); a directory root makes for
deploy is published by rename, so an honest concurrent maker wins rather
than being taken for an attacker (F07); state/ and projects/ may not be
links at all (F09); and fs_tree's own remover never follows a link nor
blocks (F08).

The tests run as an ordinary user, so `trust` stands in for root's rule:
only the directories it names (and root's own above the test's tmp
directory) are ones only root could change; every other test directory is
deploy's."""
from __future__ import annotations

import errno
import os
import threading
from pathlib import Path

import pytest

from boxmunge import fileutil, fs_nofollow, fs_tree, fs_walk
from boxmunge.paths import BoxPaths


@pytest.fixture
def trust(monkeypatch):
    """Call with the directories root owns; all others are deploy's."""
    trusted: set[tuple[int, int]] = set()

    def rule(st: os.stat_result) -> bool:
        return (st.st_dev, st.st_ino) in trusted or (st.st_uid == 0
                                                     and not st.st_mode & 0o022)
    monkeypatch.setattr(fs_walk, "_trusted_dir", rule)

    def add(*dirs: Path) -> None:
        for d in dirs:
            st = os.stat(d)
            trusted.add((st.st_dev, st.st_ino))
    return add


def _snapshot(root: Path) -> dict[str, tuple[str, int, int]]:
    return {str(p.relative_to(root)): (p.read_text() if p.is_file() else "<dir>",
                                       p.stat().st_uid, p.stat().st_mode)
            for p in sorted(root.rglob("*"))}


@pytest.fixture
def layout(tmp_path, trust):
    """The audit's F01 case: root's /opt/boxmunge-like directory holds
    `state -> <deploy's dir>/box-state`, and deploy has made box-state a
    link to an outside tree holding the names root would touch."""
    box, deploy, outside = tmp_path / "box", tmp_path / "deploy", tmp_path / "outside"
    for d in (box, deploy, outside / "health"):
        d.mkdir(parents=True)
    (outside / "health" / "p.json").write_text("keep")
    trust(box)
    (box / "state").symlink_to(deploy / "box-state")
    (deploy / "box-state").symlink_to(outside)
    return box, deploy, outside


@pytest.mark.parametrize("call", [
    lambda s: fs_nofollow.read_text_nofollow(s / "health" / "p.json"),
    lambda s: fileutil.atomic_write_text(s / "health" / "p.json", "planted"),
    lambda s: fs_nofollow.mkdir_p_deploy(s / "health" / "new"),
    lambda s: fs_nofollow.unlink_nofollow(s / "health" / "p.json"),
    lambda s: fs_tree.rmtree_nofollow(s / "health"),
], ids=["read", "write", "create", "unlink", "rmtree"])
def test_a_trusted_links_target_is_walked_under_the_same_rule(layout, call) -> None:
    box, _deploy, outside = layout
    before = _snapshot(outside)
    with pytest.raises(OSError) as e:
        call(box / "state")
    assert e.value.errno in (errno.ELOOP, errno.ENOTDIR)
    assert _snapshot(outside) == before


def test_a_trusted_link_through_a_deploy_directory_to_a_real_one_works(layout) -> None:
    """Only a link deploy could have planted is refused: a real directory
    under deploy's is reached."""
    box, deploy, _outside = layout
    (deploy / "box-state").unlink()
    (deploy / "box-state" / "health").mkdir(parents=True)
    fileutil.atomic_write_text(box / "state" / "health" / "p.json", "ok")
    assert (deploy / "box-state" / "health" / "p.json").read_text() == "ok"


@pytest.mark.parametrize("relative", [True, False], ids=["relative", "absolute"])
def test_a_root_link_to_a_stable_root_target_works(tmp_path, trust, relative) -> None:
    box = tmp_path / "box"
    (box / "real" / "sub").mkdir(parents=True)
    trust(box, box / "real", box / "real" / "sub")
    (box / "linked").symlink_to("real" if relative else box / "real")
    fs_nofollow.mkdir_p_deploy(box / "linked" / "sub" / "made")
    fileutil.atomic_write_text(box / "linked" / "sub" / "f", "x")
    assert (box / "real" / "sub" / "made").is_dir()
    assert fs_nofollow.read_text_nofollow(box / "linked" / "sub" / "f") == "x"


def test_a_link_target_that_climbs_is_refused(tmp_path, trust) -> None:
    box = tmp_path / "box"
    (box / "real").mkdir(parents=True)
    trust(box)
    (box / "up").symlink_to("real/..")
    with pytest.raises(OSError, match="climbs with"):
        fs_walk.open_dir_path(box / "up")


def test_link_expansion_is_bounded(tmp_path, trust) -> None:
    box = tmp_path / "box"
    box.mkdir()
    trust(box)
    (box / "a").symlink_to("b")
    (box / "b").symlink_to("a")
    with pytest.raises(OSError, match=f"more than {fs_walk.MAX_LINKS} links"):
        fs_walk.open_dir_path(box / "a")


@pytest.mark.parametrize("name", ["state", "projects"])
@pytest.mark.parametrize("via", ["the real path", "a linked ancestor"])
def test_state_or_projects_may_not_be_a_link(tmp_path, trust, monkeypatch, name, via) -> None:
    """F09: the upgrade shim opens state no-follow, so Python refuses the
    layout too, naming the fix. The box root is known by identity, so it
    is refused however the root is reached: here the box root is opt/boxmunge
    with opt itself a link (as /opt -> /srv/opt would be)."""
    real_opt = tmp_path / "real-opt"
    box = real_opt / "boxmunge"
    (tmp_path / "elsewhere").mkdir()
    box.mkdir(parents=True)
    (tmp_path / "opt").symlink_to(real_opt)
    trust(tmp_path, real_opt, box)
    (box / name).symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(fs_walk, "BOX_ROOT", tmp_path / "opt" / "boxmunge")
    start = box if via == "the real path" else tmp_path / "opt" / "boxmunge"
    with pytest.raises(OSError, match="bind-mount the real directory"):
        fs_walk.open_dir_path(start / name / "health", create=True)
    assert list((tmp_path / "elsewhere").iterdir()) == []


def test_the_walk_and_readiness_share_one_check(tmp_path, trust, monkeypatch) -> None:
    """linked_tree_names is what both judge by: readiness for a box's
    root, the walk for BOX_ROOT."""
    from boxmunge.readiness import _linked_trees
    paths = BoxPaths(root=tmp_path / "bm")
    (tmp_path / "elsewhere").mkdir()
    paths.root.mkdir()
    trust(paths.root)
    paths.state.symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(fs_walk, "BOX_ROOT", paths.root)
    assert fs_walk.linked_tree_names(paths.root) == ["state"]
    assert [f.id for f in _linked_trees(paths)] == ["box.linked_tree"]
    with pytest.raises(OSError, match="bind-mount the real directory"):
        fileutil.atomic_write_text(paths.health_state / "p.json", "x")
    assert list((tmp_path / "elsewhere").iterdir()) == []


def test_only_the_box_roots_identity_decides(tmp_path, trust, monkeypatch) -> None:
    """Two directories with the same layout and the same name, one of them
    BOX_ROOT: its state link is refused, the other's followed, whatever
    path reaches either."""
    (tmp_path / "real").mkdir()
    box, twin = tmp_path / "a" / "boxmunge", tmp_path / "b" / "boxmunge"
    for d in (box, twin):
        d.mkdir(parents=True)
        (d / "state").symlink_to(tmp_path / "real")
    (tmp_path / "alias").symlink_to(box)
    trust(tmp_path, box, twin)
    monkeypatch.setattr(fs_walk, "BOX_ROOT", box)
    os.close(fs_walk.open_dir_path(twin / "state"))
    for start in (box, tmp_path / "alias"):
        with pytest.raises(OSError, match="bind-mount"):
            fs_walk.open_dir_path(start / "state")
    monkeypatch.setattr(fs_walk, "BOX_ROOT", twin)
    os.close(fs_walk.open_dir_path(box / "state"))
    with pytest.raises(OSError, match="bind-mount"):
        fs_walk.open_dir_path(twin / "state")


# F07: publish-by-rename.

@pytest.fixture
def handing_over(monkeypatch) -> list[int]:
    """Root handing what it makes to deploy (deploy is this user here);
    returns the inodes handed over."""
    monkeypatch.setattr(fs_walk, "_deploy_owner", lambda: (os.getuid(), os.getgid()))
    handed: list[int] = []
    monkeypatch.setattr(fs_walk, "fchown_deploy",
                        lambda fd, what: handed.append(os.fstat(fd).st_ino))
    return handed


def test_an_honest_writer_publishing_first_wins(tmp_path, handing_over, monkeypatch) -> None:
    """The other writer makes the directory and puts its lock file in it
    just before this one publishes: this one opens the winner, and both
    writes land."""
    real = fs_walk.rename_noreplace
    target = tmp_path / "supply-chain" / "locks"

    def other_writer_first(dir_fd, src, dst):
        monkeypatch.setattr(fs_walk, "rename_noreplace", real)
        fs_nofollow.mkdir_p_deploy(target)
        (target / "theirs.lock").write_text("")
        real(dir_fd, src, dst)
    monkeypatch.setattr(fs_walk, "rename_noreplace", other_writer_first)
    fileutil.atomic_write_text(target / "mine.json", "mine")
    assert sorted(p.name for p in target.iterdir()) == ["mine.json", "theirs.lock"]
    assert [p.name for p in tmp_path.iterdir()] == ["supply-chain"]   # no temp left


def test_an_honest_writer_filling_a_published_directory_is_no_attack(tmp_path,
                                                                    handing_over) -> None:
    """Once published, the directory is in use: another writer filling it
    before this one opens a further component changes nothing."""
    first = tmp_path / "a"
    fs_nofollow.mkdir_p_deploy(first)
    (first / "lock").write_text("")
    fs_nofollow.mkdir_p_deploy(first / "b")
    assert (first / "b").is_dir() and (first / "lock").exists()


def test_without_a_handover_a_directory_filled_at_once_is_used(tmp_path, monkeypatch) -> None:
    """Not root: nothing is handed over, so nothing is checked; another
    writer filling the new directory before the open is ordinary."""
    real_mkdir = os.mkdir

    def mkdir_then_fill(name, mode=0o777, *, dir_fd=None):
        real_mkdir(name, mode, dir_fd=dir_fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
        try:
            os.close(os.open("theirs", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    monkeypatch.setattr(fs_walk.os, "mkdir", mkdir_then_fill)
    fs_nofollow.mkdir_p_deploy(tmp_path / "made")
    assert (tmp_path / "made" / "theirs").exists()


def test_a_directory_swapped_before_its_handover_is_not_handed_over(tmp_path, handing_over,
                                                                    monkeypatch) -> None:
    """Something other than the empty directory root made is at the private
    name when it is opened: refused, and nothing is chowned."""
    real_mkdir = os.mkdir

    def mkdir_then_fill(name, mode=0o777, *, dir_fd=None):
        real_mkdir(name, mode, dir_fd=dir_fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
        try:
            os.close(os.open("planted", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    monkeypatch.setattr(fs_walk.os, "mkdir", mkdir_then_fill)
    with pytest.raises(OSError, match="replaced between its mkdir and its open"):
        fs_nofollow.mkdir_p_deploy(tmp_path / "made")
    assert handing_over == [] and not (tmp_path / "made").exists()


def test_racing_publishers_share_one_directory(tmp_path, handing_over) -> None:
    target = tmp_path / "jobs"
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []

    def write(i: int) -> None:
        try:
            barrier.wait()
            fileutil.atomic_write_text(target / f"{i}.json", str(i))
        except BaseException as e:   # noqa: BLE001 — reported below
            errors.append(e)
    threads = [threading.Thread(target=write, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert sorted(p.name for p in target.iterdir()) == sorted(f"{i}.json" for i in range(8))


# F08: the remover.

def test_the_remover_removes_a_tree_and_never_follows_a_link(tmp_path) -> None:
    outside = tmp_path / "outside"
    (outside / "d").mkdir(parents=True)
    (outside / "d" / "keep").write_text("keep")
    tree = tmp_path / "tree"
    (tree / "a" / "b").mkdir(parents=True)
    (tree / "a" / "b" / "f").write_text("f")
    (tree / "a" / "link").symlink_to(outside / "d")
    os.mkfifo(tree / "a" / "fifo")
    fs_tree.rmtree_nofollow(tree)
    assert not tree.exists() and (outside / "d" / "keep").read_text() == "keep"


def test_a_fifo_swapped_in_for_a_subdirectory_fails_at_once(tmp_path, monkeypatch) -> None:
    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    real = fs_tree.lstat_beneath

    def swap(dir_fd, name):
        st = real(dir_fd, name)
        if name == "sub":
            os.rmdir(name, dir_fd=dir_fd)
            os.mkfifo(name, dir_fd=dir_fd)
        return st
    monkeypatch.setattr(fs_tree, "lstat_beneath", swap)
    with pytest.raises(OSError) as e:
        fs_tree.rmtree_nofollow(tree)
    assert e.value.errno == errno.ENOTDIR


def test_a_link_swapped_in_for_a_subdirectory_is_not_followed(tmp_path, monkeypatch) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("keep")
    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    real = fs_tree.lstat_beneath

    def swap(dir_fd, name):
        st = real(dir_fd, name)
        if name == "sub":
            os.rmdir(name, dir_fd=dir_fd)
            os.symlink(outside, name, dir_fd=dir_fd)
        return st
    monkeypatch.setattr(fs_tree, "lstat_beneath", swap)
    with pytest.raises(OSError):
        fs_tree.rmtree_nofollow(tree)
    assert (outside / "keep").read_text() == "keep"


def test_the_remover_is_depth_bounded(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(fs_tree, "MAX_DEPTH", 2)
    (tmp_path / "t" / "1" / "2" / "3" / "4").mkdir(parents=True)
    with pytest.raises(OSError, match=r"the limit, fs_tree.MAX_DEPTH.*rm -rf"):
        fs_tree.rmtree_nofollow(tmp_path / "t")


# F06: chmod.

def test_chmod_refuses_a_hard_link_and_a_fifo(tmp_path) -> None:
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("x")
    sentinel.chmod(0o600)
    (tmp_path / "tree").mkdir()
    os.link(sentinel, tmp_path / "tree" / "run.sh")
    os.mkfifo(tmp_path / "tree" / "pipe.sh", 0o600)
    for name in ("run.sh", "pipe.sh"):
        with pytest.raises(fs_nofollow.NotPlainFileError):
            fs_nofollow.chmod_nofollow(tmp_path / "tree" / name, add=0o755)
    assert sentinel.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "tree" / "pipe.sh").stat().st_mode & 0o777 == 0o600


# The macOS openat(O_CREAT) workaround (fs_nofollow._openat).

@pytest.mark.parametrize("platform, calls", [("linux", 1), ("darwin", 3)])
def test_the_create_race_retry_is_macos_only(tmp_path, monkeypatch, platform, calls) -> None:
    dir_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    made: list[str] = []

    def enoent(name, flags, mode=0o777, *, dir_fd=None):
        made.append(name)
        raise FileNotFoundError(errno.ENOENT, "No such file or directory", name)
    try:
        with monkeypatch.context() as m:
            m.setattr(fs_nofollow.sys, "platform", platform)
            m.setattr(fs_nofollow.os, "open", enoent)
            with pytest.raises(FileNotFoundError):
                fs_nofollow._openat("x.lock", os.O_CREAT | os.O_RDWR, 0o600, dir_fd)
    finally:
        os.close(dir_fd)
    assert len(made) == calls


# staging_placeholders: placeholders root makes are published, not chowned
# after the fact.

def test_placeholders_are_published_to_deploy(tmp_path, handing_over) -> None:
    from boxmunge.staging_placeholders import _on_host
    assert _on_host(tmp_path, ["data-staging", "db"], is_file=False)
    made = [tmp_path / "data-staging", tmp_path / "data-staging" / "db"]
    assert handing_over == [os.stat(p).st_ino for p in made]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["data-staging"]


def test_a_placeholder_swapped_before_its_handover_is_refused(tmp_path, handing_over,
                                                             monkeypatch) -> None:
    from boxmunge.staging_placeholders import _on_host
    real_mkdir = os.mkdir

    def mkdir_then_fill(name, mode=0o777, *, dir_fd=None):
        real_mkdir(name, mode, dir_fd=dir_fd)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
        try:
            os.close(os.open("planted", os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=fd))
        finally:
            os.close(fd)
    monkeypatch.setattr(fs_walk.os, "mkdir", mkdir_then_fill)
    with pytest.raises(OSError, match="replaced between its mkdir and its open"):
        _on_host(tmp_path, ["data-staging"], is_file=False)
    assert handing_over == [] and not (tmp_path / "data-staging").exists()


def test_a_vanished_temp_does_not_mask_the_publish_error(tmp_path, handing_over,
                                                         monkeypatch) -> None:
    def gone_then_fail(dir_fd, src, dst):
        os.rmdir(src, dir_fd=dir_fd)
        raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(fs_walk, "rename_noreplace", gone_then_fail)
    with pytest.raises(OSError) as e:
        fs_nofollow.mkdir_p_deploy(tmp_path / "made")
    assert e.value.errno == errno.EIO
