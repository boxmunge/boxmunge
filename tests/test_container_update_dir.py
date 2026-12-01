# SPDX-License-Identifier: Apache-2.0
"""state/container-updates is deploy's, in deploy's state/: root's
container-update reaches it only through a descriptor that refused a link
(container_update_dir), so a link swapped in for it or a record sends
no write elsewhere. Its run lock is root's alone, in upgrade-root/
(lock_file.open_root_lock), so deploy cannot swap it at all."""
from __future__ import annotations

import fcntl
import os
from unittest.mock import patch

import pytest

from boxmunge.container_update_dir import StateDirError, open_state_dir
from boxmunge.container_update_targets import (
    TargetStateError, read_target_state, write_target_state,
)
from boxmunge.paths import BoxPaths


@pytest.fixture
def paths(tmp_path) -> BoxPaths:
    p = BoxPaths(root=tmp_path / "bm")
    p.state.mkdir(parents=True)
    p.upgrade_state.mkdir(parents=True)
    p.config.mkdir(parents=True)
    p.config_file.write_text("hostname: t\nadmin_email: t@t\n")
    return p


def _linked(paths: BoxPaths, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, paths.container_update_state)
    return outside


def test_a_record_is_written_and_read_back(paths):
    write_target_state(paths, "app", {"status": "ok"})
    assert read_target_state(paths, "app") == {"status": "ok"}
    assert [p.name for p in paths.container_update_state.iterdir()] == ["app.json"]


def test_a_linked_directory_is_refused_for_a_write(paths, tmp_path):
    outside = _linked(paths, tmp_path)
    with pytest.raises(StateDirError, match="is a link or not a directory"):
        write_target_state(paths, "app", {"status": "ok"})
    assert list(outside.iterdir()) == []


def test_a_linked_directory_is_refused_for_a_read(paths, tmp_path):
    (_linked(paths, tmp_path) / "app.json").write_text("{}")
    with pytest.raises(TargetStateError, match="is a link or not a directory"):
        read_target_state(paths, "app")


def test_a_linked_record_is_refused_not_followed(paths, tmp_path):
    open_state_dir(paths, create=True)
    target = tmp_path / "elsewhere.json"
    target.write_text('{"status": "planted"}')
    os.symlink(target, paths.container_update_target_state("app"))
    with pytest.raises(TargetStateError):
        read_target_state(paths, "app")


def _run(paths) -> tuple[int, bool]:
    """(container-update's exit code, whether it went on to update)."""
    from boxmunge.commands.container_update_cmd import run_container_update
    with patch("boxmunge.commands.container_update_cmd._update_all", return_value=0) as update:
        rc = run_container_update(paths, dry_run=True)
    return rc, update.called


def test_the_run_lock_is_root_only_not_in_the_deploy_directory(paths, tmp_path):
    outside = _linked(paths, tmp_path)
    assert _run(paths) == (0, True)
    assert list(outside.iterdir()) == []
    assert paths.container_update_lock.parent == paths.upgrade_root
    assert paths.upgrade_root.stat().st_mode & 0o777 == 0o700
    assert paths.container_update_lock.stat().st_mode & 0o777 == 0o600


def test_a_stale_lock_in_the_old_place_holds_nothing(paths):
    """0.11's lock was state/container-updates/.lock: one held there (or
    planted by deploy) neither stops a run nor is used."""
    open_state_dir(paths, create=True)
    old = paths.container_update_state / ".lock"
    with open(old, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        assert _run(paths) == (0, True)


def test_a_held_lock_skips_the_run(paths, capsys):
    from boxmunge.lock_file import open_root_lock
    fd = open_root_lock(paths, paths.container_update_lock)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        assert _run(paths) == (0, False)
    finally:
        os.close(fd)
    assert "Another container-update is in progress" in capsys.readouterr().out


@pytest.mark.parametrize("mode", [0o750, 0o705, 0o770])
def test_an_upgrade_root_others_can_reach_is_refused(paths, capsys, mode):
    paths.upgrade_root.mkdir(mode=0o700)
    paths.upgrade_root.chmod(mode)
    assert _run(paths) == (1, False)
    err = capsys.readouterr().err
    assert "not root's alone" in err and "chmod 0700" in err
    assert not paths.container_update_lock.exists()


def test_a_linked_upgrade_root_is_refused(paths, tmp_path, capsys):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    paths.upgrade_root.symlink_to(elsewhere)
    assert _run(paths) == (1, False)
    assert "Remove it if it is a link" in capsys.readouterr().err
    assert list(elsewhere.iterdir()) == []
