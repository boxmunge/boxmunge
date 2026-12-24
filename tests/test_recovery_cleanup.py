# SPDX-License-Identifier: Apache-2.0
"""What a rehearsal leaves, and what may be removed for it (recovery.cleanup,
recovery.schedule.tick)."""
from __future__ import annotations

import os

import pytest

from boxmunge.docker_run import DockerError
from boxmunge.recovery import COULD_NOT_RUN, cleanup, evidence
from boxmunge.recovery.schedule import tick
from tests.recovery_helpers import World, fails, world  # noqa: F401


def test_a_run_is_removed_by_its_own_label_only(world: World) -> None:  # noqa: F811
    run_dir = cleanup.new_run(world.paths, "shop")
    world.made = {"container": ["c1", "c2"], "network": ["n1"], "volume": ["v1"]}
    assert cleanup.sweep(world.paths) == [f"shop/{run_dir.name}"]
    only = ["--filter", f"label=boxmunge.rehearsal=shop/{run_dir.name}"]
    assert world.docker == [
        ["docker", "ps", "--all", "--quiet", *only],
        ["docker", "rm", "--force", "--volumes", "c1", "c2"],
        ["docker", "network", "ls", "--quiet", *only], ["docker", "network", "rm", "n1"],
        ["docker", "volume", "ls", "--quiet", *only], ["docker", "volume", "rm", "v1"]]
    assert not run_dir.exists()


def test_a_real_project_named_like_a_rehearsal_is_never_asked_about(world: World) -> None:  # noqa: F811
    """Its name decides nothing: without a run's directory Docker is not
    even asked, and with one only that run's label is."""
    world.add("shop-rehearsal")
    world.made = {"container": ["shop-rehearsal-web-1"], "volume": ["shop-rehearsal_dbdata"]}
    assert cleanup.sweep(world.paths) == []
    tick(world.paths)
    assert world.docker == []
    # Its own rehearsal has a run and a label of its own.
    run_dir = cleanup.new_run(world.paths, "shop-rehearsal")
    world.made = {}
    cleanup.sweep(world.paths)
    assert all(f"label=boxmunge.rehearsal=shop-rehearsal/{run_dir.name}" in c
               for c in world.docker)
    assert world.paths.project_manifest("shop-rehearsal").exists()


def test_other_directories_are_left_alone(world: World) -> None:  # noqa: F811
    odd = world.paths.rehearsal_runs / "shop" / "notes"
    odd.mkdir(parents=True)
    outside = world.paths.root / "outside"
    outside.mkdir()
    os.symlink(outside, world.paths.rehearsal_runs / "shop" / ("a" * 16))
    assert cleanup.left_over(world.paths) == []


def test_docker_that_does_not_answer_keeps_the_directory(world: World) -> None:  # noqa: F811
    run_dir = cleanup.new_run(world.paths, "shop")
    world.on["docker"] = fails(DockerError("gone"))
    with pytest.raises(DockerError):
        cleanup.sweep(world.paths)
    assert cleanup.left_over(world.paths) == [run_dir]


def _killed(world: World):  # noqa: F811
    """As a power cut leaves it: marked running, its directory in place."""
    world.add()
    evidence.begin(world.paths, "shop", evidence.SCHEDULED)
    return cleanup.new_run(world.paths, "shop")


def test_the_health_tick_closes_and_clears_a_killed_run(world: World) -> None:  # noqa: F811
    run_dir = _killed(world)
    tick(world.paths)
    record = evidence.load(world.paths, "shop")
    assert (record["last"]["outcome"], record["last"]["cause"]) == (COULD_NOT_RUN, "interrupted")
    assert record["not_run"] == 1 and "running" not in record and not run_dir.exists()
    asked = len(world.docker)
    tick(world.paths)
    assert len(world.docker) == asked, "nothing to do costs nothing"


def test_the_tick_leaves_a_live_run_alone(world: World) -> None:  # noqa: F811
    run_dir = _killed(world)
    with evidence.run_lock(world.paths):
        tick(world.paths)
    assert run_dir.exists() and evidence.marked_running(world.paths) == ["shop"]


def test_the_next_run_clears_a_killed_one_first(world: World) -> None:  # noqa: F811
    run_dir = _killed(world)
    world.run()
    assert not run_dir.exists()
    assert world.events.index("docker") < world.events.index("lsjson")
