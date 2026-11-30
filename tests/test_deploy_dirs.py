# SPDX-License-Identifier: Apache-2.0
"""deploy_dirs: the directories deploy writes and root code paths may create.

Tests cannot chown to another user, so a root run is simulated (fake_root),
and a mode-0555 directory stands in for a root-owned one, which deploy
cannot write.
"""
from __future__ import annotations

import os

import pytest

from boxmunge import deploy_dirs

from boxmunge.deploy_dirs import (
    STATE_DIRS, deploy_dirs as existing_dirs, fix_command, prepare_deploy_dirs,
    reown_state_dirs, unwritable_by_deploy,
)
from boxmunge.paths import BoxPaths

pytestmark = pytest.mark.skipif(os.getuid() == 0, reason="root can write a 0555 directory")


def _box(tmp_path) -> BoxPaths:
    paths = BoxPaths(root=tmp_path)
    paths.state.mkdir()
    paths.projects.mkdir()
    return paths


def _root_made(path) -> None:
    """A directory deploy cannot write, as a root-made one is."""
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o555)


def test_missing_state_dirs_are_created(tmp_path, fake_root):
    paths = _box(tmp_path)
    prepare_deploy_dirs(paths)
    assert all((paths.state / name).is_dir() for name in STATE_DIRS)


def test_a_link_in_place_of_a_directory_is_not_followed(tmp_path, fake_root):
    paths = _box(tmp_path)
    outside = tmp_path / "outside"
    _root_made(outside)
    os.symlink(outside, paths.state / "scans")
    prepare_deploy_dirs(paths)
    assert outside.stat().st_mode & 0o777 == 0o555
    assert paths.state / "scans" not in existing_dirs(paths)


def test_not_root_does_nothing(tmp_path, monkeypatch):
    paths = _box(tmp_path)
    monkeypatch.setattr(deploy_dirs, "running_as_root", lambda: False)
    prepare_deploy_dirs(paths)
    assert not (paths.state / "scans").exists()


def test_unwritable_by_deploy_names_the_fix(tmp_path, fake_root):
    paths = _box(tmp_path)
    _root_made(paths.state / "kev")
    [blocked] = unwritable_by_deploy(paths)
    assert fix_command(blocked) == f"sudo chown -R deploy:deploy {paths.state / 'kev'}"


def test_unwritable_by_deploy_is_none_without_a_deploy_user(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy_dirs, "deploy_ids", lambda: None)
    assert unwritable_by_deploy(_box(tmp_path)) is None


class TestRootMadeContainerUpdates:
    """0.11's root container-update timer made state/container-updates as
    root:root 0755, so deploy could not remove a project's entry there
    (project-delete). The upgrade gives the directory and its files to deploy."""

    def _root_made(self, paths: BoxPaths):
        d = paths.state / "container-updates"
        d.mkdir()
        (d / "app.json").write_text("{}")
        (d / ".lock").write_text("")
        d.chmod(0o755)
        return d

    def test_is_in_the_deploy_set(self):
        assert "container-updates" in STATE_DIRS

    def test_the_directory_its_lock_and_entries_go_to_deploy(self, tmp_path, fake_root):
        paths = _box(tmp_path)
        d = self._root_made(paths)
        assert reown_state_dirs(paths) == []
        inodes = {str(p.stat().st_ino) for p in (d, d / "app.json", d / ".lock")}
        assert inodes <= set(fake_root)

    def test_a_link_inside_is_reported_and_not_followed(self, tmp_path, fake_root):
        paths = _box(tmp_path)
        d = self._root_made(paths)
        outside = tmp_path / "outside.json"
        outside.write_text("{}")
        os.symlink(outside, d / "planted.json")
        [problem] = reown_state_dirs(paths)
        assert str(d / "planted.json") in problem and "not re-owned" in problem
        assert str(outside.stat().st_ino) not in fake_root
        assert str(d.stat().st_ino) in fake_root

    def test_a_link_in_place_of_the_directory_is_reported(self, tmp_path, fake_root):
        paths = _box(tmp_path)
        outside = tmp_path / "outside"
        outside.mkdir()
        os.symlink(outside, paths.state / "container-updates")
        [problem] = reown_state_dirs(paths)
        assert "container-updates" in problem and fix_command(
            paths.state / "container-updates") not in problem
        assert str(outside.stat().st_ino) not in fake_root

    def test_not_root_does_nothing(self, tmp_path, monkeypatch):
        paths = _box(tmp_path)
        d = self._root_made(paths)
        monkeypatch.setattr(deploy_dirs, "running_as_root", lambda: False)
        monkeypatch.setattr(os, "fchown", lambda *a: pytest.fail("chowned"))
        assert reown_state_dirs(paths) == []
        assert d.is_dir()


@pytest.mark.parametrize("kind", ["hardlink", "fifo", "subdir"])
def test_a_non_plain_entry_is_left_and_reported(tmp_path, fake_root, kind):
    paths = _box(tmp_path)
    d = paths.state / "container-updates"
    d.mkdir()
    entry = d / "odd"
    if kind == "hardlink":
        other = tmp_path / "other.json"
        other.write_text("{}")
        os.link(other, entry)
    elif kind == "fifo":
        os.mkfifo(entry)
    else:
        entry.mkdir()
    ino = str(entry.lstat().st_ino)
    [problem] = reown_state_dirs(paths)
    assert str(entry) in problem and "not re-owned" in problem
    assert ino not in fake_root
    assert str(d.stat().st_ino) in fake_root
