# SPDX-License-Identifier: Apache-2.0
"""state/container-updates is deploy's, in deploy's state/: root's
container-update reaches it only through a descriptor that refused a link
(container_update_dir), so a link swapped in for it, its lock or a record
sends no write elsewhere, and a lock swapped mid-take stops the run."""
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


def test_the_run_refuses_a_linked_directory_and_makes_no_lock(paths, tmp_path, capsys):
    from boxmunge.commands.container_update_cmd import run_container_update
    outside = _linked(paths, tmp_path)
    with patch("boxmunge.commands.container_update_cmd.update_target_locked") as update:
        assert run_container_update(paths) == 1
    update.assert_not_called()
    assert list(outside.iterdir()) == []
    assert "is a link or not a directory" in capsys.readouterr().err


def test_a_lock_swapped_while_taken_stops_the_run(paths, capsys):
    from boxmunge.commands.container_update_cmd import run_container_update
    real_flock = fcntl.flock

    def flock_then_swap(f, op):
        real_flock(f, op)
        if op & fcntl.LOCK_EX:   # another opener now locks a fresh inode
            fresh = paths.container_update_state / "fresh"
            fresh.write_text("")
            os.replace(fresh, paths.container_update_lock)

    with patch("boxmunge.commands.container_update_cmd.fcntl.flock", flock_then_swap), \
         patch("boxmunge.commands.container_update_cmd.update_target_locked") as update:
        assert run_container_update(paths) == 1
    update.assert_not_called()
    assert "was replaced or removed" in capsys.readouterr().err
