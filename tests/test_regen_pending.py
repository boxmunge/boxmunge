# SPDX-License-Identifier: Apache-2.0
"""A project the upgrade apply could not regenerate (its lock stayed held)
is retried, then recorded as pending regeneration in root's record, said
last in the apply's output, warned of by `health`, waited for by the Docker
patch, and cleared by its next regeneration. Its overlay's stamp tells a
regeneration by the running release from a write by an older one."""
from __future__ import annotations

import threading
from unittest.mock import patch

import pytest

from boxmunge import (
    docker_patch_record, fileutil, overlay_stamp, regen_pending, upgrade_exclusions,
)
from boxmunge.commands.upgrade_cmd import _run_apply
from boxmunge.commands.upgrade_steps import Restart
from boxmunge.fileutil import project_lock
from boxmunge.health_checks.overlay_regen import check_overlay_regen
from boxmunge.paths import BoxPaths
from boxmunge.root_record import read_json
from tests.test_docker_patch import NIGHT, TARGETS, Box, _run, box  # noqa: F401 - fixture

P = "myapp"
RUNNING = overlay_stamp.running_release()


def _old_overlay(paths: BoxPaths, name: str = P) -> None:
    """The project as an older release left it: a manifest, and an overlay
    with no stamp."""
    (paths.projects / name).mkdir(parents=True, exist_ok=True)
    (paths.projects / name / "manifest.yml").write_text(f"project: {name}\n")
    paths.project_compose_override(name).write_text("services: {}\n")


def _stamped_overlay(paths: BoxPaths, name: str = P, release: str = RUNNING) -> None:
    paths.project_compose_override(name).write_text(
        f"# boxmunge overlay generation {overlay_stamp.GENERATION}, written by {release} "
        f"(generated)\nservices: {{}}\n")


def _deployed(paths: BoxPaths) -> None:
    from boxmunge.commands.deploy import run_deploy
    from boxmunge.project_registry import add_project
    from tests.bundle_helpers import place_bundle
    from tests.stage_helpers import V1
    from tests.txn_helpers import docker_off
    add_project(P, paths)
    place_bundle(paths, timestamp=V1)
    with docker_off():
        assert run_deploy(P, paths, ref=V1) == 0


# --- the overlay's stamp ---

def test_a_regeneration_stamps_the_overlay_with_the_rules_and_the_release(paths) -> None:
    _deployed(paths)
    first = paths.project_compose_override(P).read_text().splitlines()[0]
    assert first.startswith(f"# boxmunge overlay generation {overlay_stamp.GENERATION}, "
                            f"written by {RUNNING} ")
    assert overlay_stamp.read_stamp(paths, P) == overlay_stamp.Stamp(
        overlay_stamp.GENERATION, RUNNING)


def test_an_overlay_without_a_stamp_is_generation_0_and_none_is_none(paths) -> None:
    assert overlay_stamp.read_stamp(paths, P) is None
    _old_overlay(paths)
    assert overlay_stamp.read_stamp(paths, P) == overlay_stamp.Stamp(0, None)


# --- the apply ---

@pytest.fixture
def quick_wait(monkeypatch) -> None:
    monkeypatch.setattr(upgrade_exclusions, "BUSY_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(fileutil, "LOCK_POLL_SECONDS", 0.02)
    monkeypatch.setattr(fileutil, "lock_holder", lambda _p: "pid 4242: boxmunge backup")


def _held(paths: BoxPaths, until: threading.Event) -> threading.Thread:
    held = threading.Event()

    def hold() -> None:
        with project_lock(P, paths):
            held.set()
            until.wait(10)
    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    return holder


def test_a_lock_held_past_the_wait_is_retried_recorded_and_said_last(
        paths, quick_wait, fake_timers, capsys) -> None:
    _deployed(paths)
    paths.project_compose_override(P).write_text("services: {}\n")  # an older release's
    alerts = []
    release = threading.Event()
    holder = _held(paths, release)
    try:
        with patch("boxmunge.commands.upgrade_cmd.caddy_reload"), \
                patch("boxmunge.commands.upgrade_cmd.restart_projects", return_value=Restart()), \
                patch("boxmunge.upgrade_exclusions.notify",
                      lambda p, title, body, **k: alerts.append(body)):
            rc = _run_apply(paths, "0.12.0", RUNNING)
    finally:
        release.set()
        holder.join()
    assert rc == 0  # a busy project never rolls the upgrade back
    out, err = capsys.readouterr()
    assert f"Retrying the busy project(s) once more: {P}" in out
    assert out.count(f"{P} is busy") == 2  # the wait, then the retry's
    assert regen_pending.pending(paths) == {P: RUNNING}
    last = err.strip().splitlines()[-1]
    assert last.startswith("WARNING: 1 project(s) were busy")
    assert "recorded as pending regeneration" in last
    assert f"`prod-deploy {P} --redeploy`" in last
    assert any("recorded as pending regeneration" in a for a in alerts)


def test_a_project_released_before_the_retry_is_applied_not_recorded(
        paths, quick_wait, monkeypatch) -> None:
    _deployed(paths)
    release = threading.Event()
    holder = _held(paths, release)
    real = upgrade_exclusions._WaitBudget
    budgets = []

    def budget() -> upgrade_exclusions._WaitBudget:
        if budgets:  # the retry's: the holder lets go
            release.set()
            holder.join()
        budgets.append(1)
        return real()
    monkeypatch.setattr(upgrade_exclusions, "_WaitBudget", budget)
    _m, regen, excluded = upgrade_exclusions.apply_projects(paths)
    assert excluded.busy == [] and regen.processed == [P]
    assert regen_pending.pending(paths) == {}


def test_a_record_that_cannot_be_written_is_said_and_the_apply_goes_on(
        paths, quick_wait, monkeypatch) -> None:
    _deployed(paths)

    def broken(paths, names) -> None:
        raise regen_pending.RecordError("disk full")
    monkeypatch.setattr(regen_pending, "record", broken)
    release = threading.Event()
    holder = _held(paths, release)
    try:
        _m, _regen, excluded = upgrade_exclusions.apply_projects(paths)
    finally:
        release.set()
        holder.join()
    assert excluded.busy == [P] and "disk full" in excluded.unrecorded
    assert "could NOT be recorded" in upgrade_exclusions.pending_text(paths, excluded)


# --- clearing ---

def test_the_next_regeneration_clears_the_entry(paths) -> None:
    _deployed(paths)
    paths.project_compose_override(P).write_text("services: {}\n")
    regen_pending.record(paths, [P])
    assert regen_pending.pending(paths) == {P: RUNNING}
    from boxmunge.compose import prepare_compose_override
    from boxmunge.manifest import load_manifest
    from tests.txn_helpers import docker_off
    with docker_off():
        prepare_compose_override(paths, load_manifest(paths.project_manifest(P)))
    assert P not in read_json(paths, paths.regen_pending, "x")
    assert regen_pending.pending(paths) == {}


def test_a_regeneration_as_deploy_ends_the_entry_by_its_stamp(paths, monkeypatch) -> None:
    """deploy cannot write upgrade-root/: the entry stays in the file, and
    root's next read sees the overlay the running release wrote."""
    _old_overlay(paths)
    regen_pending.record(paths, [P])

    def not_root(*_a, **_k):
        raise PermissionError("upgrade-root/ is root's alone")
    with monkeypatch.context() as m:
        m.setattr(regen_pending, "read_json", not_root)
        regen_pending.clear(paths, P)  # as deploy: nothing written, nothing raised
    assert P in read_json(paths, paths.regen_pending, "x")
    _stamped_overlay(paths, release="0.12.0")  # an older release's process wrote it
    assert regen_pending.pending(paths) == {P: RUNNING}
    _stamped_overlay(paths)
    assert regen_pending.pending(paths) == {}


def test_a_deleted_project_no_longer_counts(paths) -> None:
    _old_overlay(paths)
    regen_pending.record(paths, [P])
    import shutil
    shutil.rmtree(paths.projects / P)
    assert regen_pending.pending(paths) == {}


# --- health ---

def test_health_warns_for_a_pending_project_naming_the_fix(paths) -> None:
    _old_overlay(paths)
    regen_pending.record(paths, [P])
    check = check_overlay_regen(paths)
    assert check.status == "warn"
    assert f"{P}: the upgrade to {RUNNING} did not regenerate it" in check.detail
    assert f"`prod-deploy {P} --redeploy`" in check.detail
    assert check.detail.count(P + ":") == 1  # not named again as stale


def test_health_warns_for_an_overlay_older_than_the_rules(paths) -> None:
    _old_overlay(paths)
    check = check_overlay_regen(paths)
    assert check.status == "warn"
    assert "predates this release's overlay rules (generation 0" in check.detail
    assert f"`prod-deploy {P} --redeploy`" in check.detail


def test_health_is_ok_when_every_overlay_is_current(paths) -> None:
    _old_overlay(paths)
    _stamped_overlay(paths)
    assert check_overlay_regen(paths).status == "ok"


def test_health_warns_for_a_record_it_cannot_read(paths) -> None:
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    paths.regen_pending.write_text("{not json")
    check = check_overlay_regen(paths)
    assert check.status == "warn" and "is not JSON" in check.detail


# --- the Docker patch ---

def test_the_docker_patch_waits_for_a_pending_project(paths, box: Box) -> None:  # noqa: F811
    regen_pending.record(paths, ["shop"])
    assert _run(paths) == 0 and _run(paths) == 0
    assert box.installs == [] and box.restarted == []
    record = docker_patch_record.read_record(paths)
    assert record["result"] == "deferred" and record["night"] == NIGHT
    assert "shop (not regenerated by the upgrade" in record["detail"]
    assert "`prod-deploy shop --redeploy`" in record["detail"]
    waiting = [t for t, _b, _p in box.alerts if "waiting for projects" in t]
    assert waiting == ["Docker patch waiting for projects to be redeployed"]  # once a night


def test_the_docker_patch_proceeds_once_the_project_is_regenerated(paths, box: Box) -> None:  # noqa: F811
    regen_pending.record(paths, ["shop"])
    assert _run(paths) == 0 and box.installs == []
    _stamped_overlay(paths, "shop")
    assert _run(paths) == 0
    assert box.installs == [(TARGETS, False)]


def test_the_docker_patch_proceeds_with_none_pending(paths, box: Box) -> None:  # noqa: F811
    assert _run(paths) == 0 and box.installs == [(TARGETS, False)]
