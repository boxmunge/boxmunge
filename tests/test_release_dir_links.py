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

from boxmunge import fileutil, fs_nofollow, fs_tree, fs_walk, image_pins, release, release_keep, user_drift
from boxmunge.paths import BoxPaths

P = "myapp"


@pytest.fixture
def as_root(monkeypatch) -> None:
    monkeypatch.setattr(fs_walk, "_trusted_dir",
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


BUNDLE = f"{P}-2026-11-30T000000000000.tar.gz"
OLDER = f"{P}-2026-11-29T000000000000.tar.gz"


def _inbox(paths: BoxPaths) -> None:
    paths.inbox.mkdir(parents=True)
    (paths.inbox / BUNDLE).write_bytes(b"new bundle")
    (paths.inbox / OLDER).write_bytes(b"old bundle")


def test_a_consumed_bundle_moves_by_rename(paths) -> None:
    from boxmunge.source import consume_bundle
    _inbox(paths)
    consume_bundle(paths.inbox / BUNDLE, P, paths)
    assert sorted(p.name for p in paths.inbox_consumed.iterdir()) == [OLDER, BUNDLE]
    assert (paths.inbox_consumed / BUNDLE).read_bytes() == b"new bundle"


def test_a_linked_consumed_directory_is_refused(paths, tmp_path, as_root) -> None:
    """The review's case: inbox/.consumed linked to a deploy directory, with
    the bundle's name there a link to a root file. Nothing is written."""
    from boxmunge.source import consume_bundle
    _inbox(paths)
    victim = tmp_path / "authorized_keys"
    victim.write_text("keep")
    outside = tmp_path / "shm"
    outside.mkdir()
    (outside / BUNDLE).symlink_to(victim)
    paths.inbox_consumed.symlink_to(outside)
    with pytest.raises(OSError):
        consume_bundle(paths.inbox / BUNDLE, P, paths)
    assert victim.read_text() == "keep" and (paths.inbox / BUNDLE).exists()


def test_a_move_across_filesystems_fails_and_copies_nothing(paths, monkeypatch) -> None:
    """A rename that crosses filesystems is an error, never a copy that
    would open the destination following a link."""
    import errno
    from boxmunge.source import consume_bundle
    _inbox(paths)

    def exdev(*a, **k):
        raise OSError(errno.EXDEV, "Invalid cross-device link")
    monkeypatch.setattr(fs_tree.os, "rename", exdev)
    with pytest.raises(OSError, match="cross-device"):
        consume_bundle(paths.inbox / BUNDLE, P, paths)
    assert list(paths.inbox_consumed.iterdir()) == []


def test_copytree_nofollow_copies_and_refuses_a_linked_destination(paths, tmp_path,
                                                                   as_root) -> None:
    src = tmp_path / "canary"
    (src / "sub").mkdir(parents=True)
    (src / "manifest.yml").write_text("m")
    (src / "sub" / "f").write_text("f")
    fs_tree.copytree_nofollow(src, paths.project_dir("copy"))
    assert (paths.project_dir("copy") / "sub" / "f").read_text() == "f"
    outside = tmp_path / "outside"
    outside.mkdir()
    _link(paths.projects / "linked", outside)
    with pytest.raises(OSError):
        fs_tree.copytree_nofollow(src, paths.projects / "linked" / "x")
    assert list(outside.iterdir()) == []


def test_link_nofollow_refuses_a_linked_directory(paths, tmp_path, as_root) -> None:
    outside = _outside(tmp_path)
    before = _snapshot(outside)
    (paths.project_dir(P) / "tmp").write_text("t")
    _link(paths.project_dir(P) / "backups", outside)
    with pytest.raises(OSError):
        fs_tree.link_nofollow(paths.project_dir(P) / "tmp",
                              paths.project_dir(P) / "backups" / "snap")
    assert _snapshot(outside) == before


def test_the_isolation_check_writes_through_no_planted_link(tmp_path) -> None:
    """The review's case: the check's scratch holds compose.candidate.yml as
    a link to a root file. The write is refused; the file is untouched."""
    from boxmunge.staging_isolation import _without_read_files
    compose = tmp_path / "compose.yml"
    compose.write_text("services:\n  web:\n    image: nginx\n    env_file: x.env\n")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    victim = tmp_path / "authorized_keys"
    victim.write_text("keep")
    (scratch / "compose.candidate.yml").symlink_to(victim)
    with pytest.raises(OSError, match="symlink"):
        _without_read_files(compose, scratch / "compose.candidate.yml")
    assert victim.read_text() == "keep"


@pytest.mark.parametrize("module, attr", [("boxmunge.staging_isolation", "check_install_isolation"),
                                          ("boxmunge.commands.git_deploy", "prove_disjoint_git")])
def test_isolation_scratch_is_root_private(module, attr) -> None:
    """Neither scratch is made in the deploy-writable .releases/: no dir=."""
    import ast
    import importlib
    import inspect
    source = inspect.getsource(getattr(importlib.import_module(module), attr))
    calls = [n for n in ast.walk(ast.parse(source.strip() if source.startswith(" ") else source))
             if isinstance(n, ast.Call) and ast.unparse(n.func) == "tempfile.TemporaryDirectory"]
    assert calls and all(k.arg != "dir" for c in calls for k in c.keywords)


def test_mkstemp_beneath_refuses_a_linked_directory(paths, tmp_path, as_root) -> None:
    outside = _outside(tmp_path)
    before = _snapshot(outside)
    _link(paths.project_dir(P) / "backups", outside)
    with pytest.raises(OSError):
        fs_tree.mkstemp_beneath(paths.project_dir(P) / "backups", prefix=".encrypt-")
    assert _snapshot(outside) == before


def test_mkstemp_beneath_makes_a_new_private_file(tmp_path) -> None:
    fd, path = fs_tree.mkstemp_beneath(tmp_path, prefix=".t-", suffix=".tmp")
    os.close(fd)
    assert path.parent == tmp_path and path.name.startswith(".t-") and path.name.endswith(".tmp")
    assert path.stat().st_mode & 0o777 == 0o600


# F02: an intermediate component (.releases) swapped for a link after the
# earlier checks and before each anchor is opened. The outside tree holds
# every final name, and must keep its contents, owners and modes.

def _state(root: Path) -> dict[str, tuple[str, int, int]]:
    return {k: (v, os.lstat(root / k).st_uid, os.lstat(root / k).st_mode)
            for k, v in _snapshot(root).items()}


def _swap_releases(paths: BoxPaths, outside: Path) -> None:
    rel = paths.project_releases(P)
    shutil.rmtree(rel)
    rel.symlink_to(outside)


@pytest.fixture
def chowns(monkeypatch) -> list[int]:
    """Root handing trees to deploy; returns the inodes it would re-own."""
    monkeypatch.setattr(fs_walk, "running_as_root", lambda: True)
    monkeypatch.setattr(fs_walk, "_deploy_owner", lambda: (os.getuid(), os.getgid()))
    done: list[int] = []
    monkeypatch.setattr(os, "fchown", lambda fd, *a: done.append(os.fstat(fd).st_ino))
    return done


def test_keeping_the_previous_release_follows_no_swapped_releases(paths, tmp_path, as_root,
                                                                  chowns, monkeypatch) -> None:
    outside = _outside(tmp_path)
    (paths.project_dir(P) / "compose.yml").write_text("services: {}\n")
    real = release_keep.mkdir_p_deploy

    def made_then_swapped(path: Path) -> None:
        real(path)
        if path.name == "previous.building":
            _swap_releases(paths, outside)
    monkeypatch.setattr(release_keep, "mkdir_p_deploy", made_then_swapped)
    before = _state(outside)
    with pytest.raises(OSError):
        release_keep.keep_previous_release_txn(paths, P, None, None)   # type: ignore[arg-type]
    assert _state(outside) == before
    assert not set(chowns) & {os.lstat(p).st_ino for p in outside.rglob("*")}


def test_chown_tree_deploy_follows_no_swapped_ancestor(paths, tmp_path, as_root,
                                                       chowns) -> None:
    outside = _outside(tmp_path)
    before = _state(outside)
    _link(paths.project_releases(P), outside)
    fs_nofollow.chown_tree_deploy(paths.project_releases(P) / "previous.building")
    assert chowns == [] and _state(outside) == before


def test_commit_scripts_follow_no_swapped_ancestor(paths, tmp_path, as_root,
                                                   monkeypatch) -> None:
    from boxmunge import commit_scripts
    from boxmunge.git_target import GitTarget
    tree = paths.project_releases(P) / "staged"
    (tree / "repo" / "boxmunge-scripts").mkdir(parents=True)
    (tree / "repo" / "boxmunge-scripts" / "smoke.sh").write_text("#!/bin/sh\n")
    outside = tmp_path / "outside"
    (outside / "staged" / "repo" / "boxmunge-scripts").mkdir(parents=True)
    (outside / "staged" / "repo" / "boxmunge-scripts" / "smoke.sh").write_text("theirs")
    (outside / "staged" / "boxmunge-scripts").mkdir()
    (outside / "staged" / "boxmunge-scripts" / "keep").write_text("keep")
    before = _state(outside)

    def checked_then_swapped(path: Path) -> list[str]:
        _swap_releases(paths, outside)
        return []
    monkeypatch.setattr(commit_scripts, "script_links", checked_then_swapped)
    with pytest.raises(OSError):
        commit_scripts.install_commit_scripts(tree, GitTarget())
    assert _state(outside) == before


def test_a_release_entry_is_copied_into_no_swapped_ancestor(paths, tmp_path, as_root) -> None:
    outside = _outside(tmp_path)
    src = tmp_path / "src"
    src.mkdir()
    (src / "compose.yml").write_text("new")
    before = _state(outside)
    _link(paths.project_releases(P), outside)
    with pytest.raises(OSError):
        release._copy_entry(src / "compose.yml",
                            paths.project_releases(P) / "previous" / "compose.yml")
    assert _state(outside) == before
