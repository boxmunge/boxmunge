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


def test_rmtree_needs_python_3_12(tmp_path, monkeypatch) -> None:
    """3.11's rmtree can block on a FIFO swapped in for a subdirectory:
    refused before anything is removed."""
    import types
    (tmp_path / "d").mkdir()
    monkeypatch.setattr(fs_tree, "sys", types.SimpleNamespace(version_info=(3, 11, 9),
                                                              version="3.11.9"))
    with pytest.raises(OSError, match="needs Python 3.12"):
        fs_tree.rmtree_nofollow(tmp_path / "d")
    assert (tmp_path / "d").is_dir()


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


def test_a_bundle_is_extracted_beneath_its_destination(paths, tmp_path, as_root) -> None:
    """working_in: a linked directory above the destination is refused, and
    nothing is extracted where the link points."""
    import io
    import tarfile
    from boxmunge.bundle import BundleError, extract_bundle
    bundle = tmp_path / "b.tar.gz"
    with tarfile.open(bundle, "w:gz") as tar:
        data = b"project: myapp\\n"
        info = tarfile.TarInfo(f"{P}/manifest.yml")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    outside = tmp_path / "outside"
    (outside / "incoming").mkdir(parents=True)
    _link(paths.project_releases(P), outside)
    cwd = os.getcwd()
    with pytest.raises(BundleError, match="Not a directory|Too many levels"):
        extract_bundle(bundle, paths.project_releases(P) / "incoming")
    assert os.getcwd() == cwd and list((outside / "incoming").iterdir()) == []
