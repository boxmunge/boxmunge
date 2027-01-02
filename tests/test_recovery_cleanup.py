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
    only = ["--filter", f"label=boxmunge.rehearsal=shop/{run_dir.name}",
            "--filter", "label=com.docker.compose.project=shop-rehearsal"]
    assert [c for c in world.docker if "--format" not in c] == [
        ["docker", "ps", "--all", "--quiet", *only],
        ["docker", "rm", "--force", "--volumes", "c1", "c2"],
        ["docker", "network", "ls", "--quiet", *only], ["docker", "network", "rm", "n1"],
        ["docker", "volume", "ls", "--quiet", *only], ["docker", "volume", "rm", "v1"]]
    assert not run_dir.exists()


def test_a_real_project_named_like_a_rehearsal_is_never_asked_about(world: World) -> None:  # noqa: F811
    """Its name decides nothing: Docker is asked for the label alone, and
    not even that before the first rehearsal on the box."""
    world.add("shop-rehearsal")
    tick(world.paths)
    assert world.docker == []
    assert cleanup.sweep(world.paths) == []
    assert all(c[c.index("--filter") + 1] == "label=boxmunge.rehearsal" for c in world.docker)
    world.docker.clear()
    # Its own rehearsal has a run and a label of its own.
    run_dir = cleanup.new_run(world.paths, "shop-rehearsal")
    world.made = {}
    cleanup.sweep(world.paths)
    assert all(f"label=boxmunge.rehearsal=shop-rehearsal/{run_dir.name}" in c
               for c in world.docker if "--format" not in c)
    assert world.paths.project_manifest("shop-rehearsal").exists()


GONE = "shop/" + "a" * 16
COPY = "shop-rehearsal"


def test_what_docker_made_after_its_run_was_cleared_is_removed(world: World) -> None:  # noqa: F811
    """A compose client killed during `up` leaves the daemon at work."""
    ours = cleanup.label(cleanup.new_run(world.paths, "shop"))
    world.strays = {
        "container": [("c1", GONE, COPY), ("c2", ours, COPY), ("c3", "an-app-s-own", COPY),
                      ("c4", "../projects", "..-rehearsal")],
        "network": [("n1", GONE, COPY)], "volume": [("shop-rehearsal_db", GONE, COPY)]}
    assert [(what, of_run) for _rm, what, of_run in cleanup.strays(world.paths)] == [
        ("c1", GONE), ("n1", GONE), ("shop-rehearsal_db", GONE)]
    world.strays["container"].pop(1)
    assert GONE in cleanup.sweep(world.paths)
    assert [c for c in world.docker if "rm" in c] == [
        ["docker", "rm", "--force", "--volumes", "c1"], ["docker", "network", "rm", "n1"],
        ["docker", "volume", "rm", "shop-rehearsal_db"]]


def test_a_release_that_labels_its_own_service_keeps_it(world: World) -> None:  # noqa: F811
    """The label alone does not make it a rehearsal's: Compose's own says
    whose it is, and no compose file or image can change that one."""
    world.add()
    world.strays = {
        "container": [("live", GONE, "shop"), ("other", GONE, "blog"), ("none", GONE, ""),
                      ("odd", f"a\tb\nc1\t{GONE}", COPY)],
        "network": [("live-net", GONE, "shop")], "volume": [("live-data", GONE, "shop")]}
    assert cleanup.strays(world.paths) == [] and cleanup.sweep(world.paths) == []
    assert not [c for c in world.docker if "rm" in c]


def test_a_registered_project_of_the_copy_s_name_keeps_everything(world: World) -> None:  # noqa: F811
    world.strays = {"container": [("c1", GONE, COPY)], "volume": [("v1", GONE, COPY)]}
    assert len(cleanup.strays(world.paths)) == 2
    (world.paths.state / "projects.txt").write_text(f"{COPY}\n")
    assert cleanup.sweep(world.paths) == []
    assert not [c for c in world.docker if "rm" in c]


def test_the_health_tick_removes_strays_unless_a_run_is_going(world: World) -> None:  # noqa: F811
    world.add()
    world.run()
    world.strays = {"container": [("c1", GONE, COPY)]}
    with evidence.run_lock(world.paths):
        tick(world.paths)
    assert not [c for c in world.docker if "c1" in c]
    tick(world.paths)
    assert [c for c in world.docker if "c1" in c] == [
        ["docker", "rm", "--force", "--volumes", "c1"]]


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
    with evidence.run_lock(world.paths):   # with nothing to do it does not ask for the lock
        tick(world.paths)
    assert all("--format" in c for c in world.docker[asked:]), "it only looks"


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
