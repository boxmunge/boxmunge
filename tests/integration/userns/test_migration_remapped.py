"""The migration and its rollback on a real daemon, whole and killed at every step.

Every kill must leave a box that still runs unremapped or that the same
command, run again, completes; and from any kill, userns-rollback must put
the box back as it was. The project's container sees the same files, owners
and modes before the migration, after it and after the rollback.
"""
from __future__ import annotations

import os
import shutil
import time
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from boxmunge.paths import BoxPaths
from boxmunge.userns import offset as uo
from boxmunge.userns.commit import commit
from boxmunge.userns.engine import migrate
from boxmunge.userns.journal import load_journal
from boxmunge.userns.rollback import rollback
from boxmunge.userns.switch import MigrationError
from tests.integration.userns import migration_box as mb
from tests.integration.userns.conftest import USERNS_DIND
from tests.integration.userns.crashsweep import count, crash_before, crash_points
from tests.integration.userns.dockerd import (
    FakeTimers, ProcessDaemon, prior_daemon_json, write_daemon_json,
)

# Each crash sweep takes a quarter of the remapped-daemon tier: CI's shards
# place this module's tests one by one (tests/shard.py), not the module whole.
pytestmark = [*USERNS_DIND, pytest.mark.shard_by_test]


@pytest.fixture(scope="module")
def box(tmp_path_factory):
    root = tmp_path_factory.mktemp("migration") / "boxmunge"
    for sub in ("config", "projects", "state/deploy", "state/health", "logs", "caddy/sites",
                "system", "upgrade-state"):
        (root / sub).mkdir(parents=True)
    paths = BoxPaths(root=root)
    with pytest.MonkeyPatch.context() as mp:
        mb.stand_ins(mp)
        mb.make_box(paths)
        before = (mb.view(), mb.host_owners(paths))
        yield paths, before, root.parent / "img"
        journal = load_journal(paths)
        down = ("compose", "-p", mb.PROJECT, "down", "-v")
        if journal is not None and journal.phase == "committed":
            mb.docker(*down, cwd=paths.project_dir(mb.PROJECT), check=False)
            mb.docker("network", "rm", "boxmunge-proxy", check=False)
            daemon = ProcessDaemon()
            daemon.stop()
            write_daemon_json(prior_daemon_json())
            # The commit emptied the prior store but not the old daemon's
            # build cache, whose records now name layers that are gone: a
            # later module's build would fail ("unlazy requires an applier").
            shutil.rmtree("/var/lib/docker/buildkit", ignore_errors=True)
            daemon.start()  # on a prior store the commit emptied
        elif journal is not None and journal.phase != "rolled-back":
            _rollback(paths, root.parent / "img")
        mb.docker(*down, cwd=paths.project_dir(mb.PROJECT), check=False)
        mb.docker("network", "rm", "boxmunge-proxy", check=False)


def _migrate(paths, images, *, upgrade_target: str | None = None) -> None:
    migrate(paths, daemon=ProcessDaemon(), timers=FakeTimers(), images_dir=images,
            upgrade_target=upgrade_target)


def _rollback(paths, images) -> None:
    rollback(paths, daemon=ProcessDaemon(), timers=FakeTimers(), images_dir=images)


def _as_before(paths, before) -> None:
    assert not mb.daemon_remapped() and uo.recorded_offset(paths) is None
    assert (mb.view(), mb.host_owners(paths)) == before
    assert len(mb.proxy_routes()) == 1, mb.proxy_routes()


def _migrated(paths, before) -> None:
    s = uo.remap_offset(paths)
    assert s > 0 and mb.daemon_remapped() and load_journal(paths).phase == "applied"
    assert mb.view() == before[0]
    assert mb.host_owners(paths) == {k: (u + s, g + s) for k, (u, g) in before[1].items()}
    assert len(mb.proxy_routes()) == 1, mb.proxy_routes()


def test_migrate_then_roll_back(box) -> None:
    paths, before, images = box
    _as_before(paths, before)
    _migrate(paths, images)
    _migrated(paths, before)
    with pytest.raises(MigrationError, match="already applied"):
        _migrate(paths, images)
    _rollback(paths, images)
    _as_before(paths, before)
    assert load_journal(paths).phase == "rolled-back"
    s = load_journal(paths).offset
    assert not os.path.lexists(f"/var/lib/docker/{s}.{s}")


@pytest.fixture
def rolled_back_once(box):
    """The box as test_migrate_then_roll_back leaves it: migrated once, then
    rolled back. Sharded by test, a test here may run without the ones
    before it in this module; this gives it the box it gets after them."""
    paths, _, images = box
    if load_journal(paths) is None:
        _migrate(paths, images)
        _rollback(paths, images)
    assert load_journal(paths).phase == "rolled-back"
    return box


def _recover(paths, images, before, n: int, *, upgrade_target: str | None = None) -> None:
    """After a kill: odd kills resume the migration, even ones roll it back."""
    journal = load_journal(paths)
    if journal is None or journal.phase == "rolled-back":
        _as_before(paths, before)  # killed before the migration journalled anything
        return
    recorded_target = journal.items.get("upgrade-step")
    if n % 2:
        _migrate(paths, images, upgrade_target=upgrade_target)
        _migrated(paths, before)
        if upgrade_target is not None:
            assert load_journal(paths).items["upgrade-step"] == upgrade_target
    _rollback(paths, images)
    _as_before(paths, before)
    if recorded_target is not None:
        assert load_journal(paths).items["upgrade-step"] == recorded_target


def test_a_kill_at_any_step_of_the_migration_is_recoverable(rolled_back_once) -> None:
    paths, before, images = rolled_back_once
    labels = count(lambda: _migrate(paths, images))
    _rollback(paths, images)
    points = crash_points(labels)
    print(f"\nmigration: {len(labels)} changes, {len(points)} kill points")
    started = time.monotonic()
    for n in points:
        at = time.monotonic()
        assert crash_before(n, lambda: _migrate(paths, images)) == 137, (n, labels[n - 1])
        try:
            _recover(paths, images, before, n)
        except BaseException as e:
            raise AssertionError(f"after a kill before change {n} ({labels[n - 1]}): {e}") from e
        print(f"kill {n} ({labels[n - 1]}): recovered in {time.monotonic() - at:.0f}s")
    print(f"swept in {time.monotonic() - started:.0f}s")


def test_a_kill_at_any_step_of_the_bridge_upgrade_migration_is_recoverable(
        rolled_back_once) -> None:
    """The shim's bridge entry uses the same crash-safe engine before stash/swap.

    Unlike the manual entry above, this records the upgrade target and
    suppresses the engine's own alert. Alternating resume and rollback
    proves both exits remain available throughout the bridge migration.
    """
    paths, before, images = rolled_back_once
    target = "0.13.0"
    labels = count(lambda: _migrate(paths, images, upgrade_target=target))
    _migrated(paths, before)
    assert load_journal(paths).items["upgrade-step"] == target
    _rollback(paths, images)
    _as_before(paths, before)
    assert load_journal(paths).items["upgrade-step"] == target
    points = crash_points(labels)
    print(f"\nbridge migration: {len(labels)} changes, {len(points)} kill points")
    for n in points:
        assert crash_before(n, lambda: _migrate(
            paths, images, upgrade_target=target)) == 137, (n, labels[n - 1])
        try:
            _recover(paths, images, before, n, upgrade_target=target)
        except BaseException as e:
            raise AssertionError(f"after a bridge kill before change {n} "
                                 f"({labels[n - 1]}): {e}") from e


def test_a_kill_at_any_step_of_the_rollback_is_recoverable(rolled_back_once) -> None:
    paths, before, images = rolled_back_once
    _migrate(paths, images)
    labels = count(lambda: _rollback(paths, images))
    points = crash_points(labels)
    print(f"\nrollback: {len(labels)} changes, {len(points)} kill points")
    for n in points:
        _migrate(paths, images)
        assert crash_before(n, lambda: _rollback(paths, images)) == 137, (n, labels[n - 1])
        try:
            _rollback(paths, images)
            _as_before(paths, before)
        except BaseException as e:
            raise AssertionError(f"after a kill before rollback change {n} "
                                 f"({labels[n - 1]}): {e}") from e


def test_commit_after_the_soak_removes_the_old_store(rolled_back_once) -> None:
    """Last in this module: the prior store is gone afterwards."""
    paths, before, images = rolled_back_once
    _migrate(paths, images)
    prior = load_journal(paths).prior_store
    applied = datetime.fromisoformat(load_journal(paths).applied_at)
    assert Path(prior["store_root"]).is_dir()
    commit(paths, now=applied + timedelta(hours=49), images_dir=images)
    assert load_journal(paths).phase == "committed" and not Path(prior["store_root"]).exists()
    assert not os.path.lexists("/var/lib/docker/volumes") and not images.exists()
    assert mb.view() == before[0]
    with pytest.raises(MigrationError, match="committed"):
        _rollback(paths, images)
