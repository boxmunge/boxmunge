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
    docker_patch, docker_patch_record, fileutil, overlay_stamp, regen_pending,
    upgrade_exclusions,
)
from boxmunge.commands.upgrade_cmd import _run_apply
from boxmunge.commands.upgrade_steps import Restart
from boxmunge.fileutil import project_lock
from boxmunge.health_checks.overlay_regen import check_overlay_regen
from boxmunge.paths import BoxPaths
from boxmunge.root_record import read_json
from tests.test_docker_patch import (  # noqa: F401 - box is a fixture
    IN_WINDOW, NIGHT, PREVIOUS, TARGETS, Box, _run, box,
)

P = "myapp"
RUNNING = "9.9.1"   # never an older release's version, whatever the checkout's


@pytest.fixture(autouse=True)
def _running_release(monkeypatch) -> None:
    monkeypatch.setattr(overlay_stamp, "get_release_semver", lambda: RUNNING)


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
                patch("boxmunge.plugin_grant_migration.upgrade_access"), \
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
    assert "still needs its config regenerated" in last
    assert f"`prod-deploy {P} --redeploy`" in last
    assert any("still needs its config regenerated" in a for a in alerts)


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
    assert "could NOT be noted" in upgrade_exclusions.pending_text(paths, excluded)


# --- ending an entry ---

def test_the_next_regeneration_ends_the_entry(paths) -> None:
    _deployed(paths)
    paths.project_compose_override(P).write_text("services: {}\n")
    regen_pending.record(paths, [P])
    assert regen_pending.pending(paths) == {P: RUNNING}
    from boxmunge.compose import prepare_compose_override
    from boxmunge.manifest import load_manifest
    from tests.txn_helpers import docker_off
    with docker_off():
        prepare_compose_override(paths, load_manifest(paths.project_manifest(P)))
    assert regen_pending.pending(paths) == {}
    assert P in read_json(paths, paths.regen_pending, "x")  # kept, no longer counted
    regen_pending.record(paths, [])  # the next apply's record drops it
    assert read_json(paths, paths.regen_pending, "x") == {}


def test_an_older_releases_write_does_not_end_the_entry(paths) -> None:
    _old_overlay(paths)
    regen_pending.record(paths, [P])
    _stamped_overlay(paths, release="0.12.0")  # an older release's process still running
    assert regen_pending.pending(paths) == {P: RUNNING}
    _stamped_overlay(paths)
    assert regen_pending.pending(paths) == {}


def test_a_regeneration_put_back_keeps_the_entry(paths, monkeypatch) -> None:
    """A paused project's offline regeneration that its start check refuses
    puts the previous overlay back: the entry still counts."""
    from boxmunge.commands import upgrade_offline
    from boxmunge.manifest import load_manifest
    from tests.txn_helpers import docker_off
    _deployed(paths)
    old = "services: {}\n"
    paths.project_compose_override(P).write_text(old)
    regen_pending.record(paths, [P])

    def refused(*_a, **_k):
        raise RuntimeError("start check refused")
    monkeypatch.setattr(upgrade_offline, "check_start", refused)
    with docker_off():
        why = upgrade_offline.regenerate_offline(
            paths, P, load_manifest(paths.project_manifest(P)))
    assert why is not None and "start check refused" in why
    assert paths.project_compose_override(P).read_text() == old
    assert regen_pending.pending(paths) == {P: RUNNING}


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

def _pending_shop(paths: BoxPaths) -> None:
    paths.project_compose_override("shop").write_text("services: {}\n")  # generation 0
    regen_pending.record(paths, ["shop"])


def test_the_docker_patch_waits_for_a_pending_project(paths, box: Box) -> None:  # noqa: F811
    _pending_shop(paths)
    assert _run(paths) == 0 and _run(paths) == 0
    assert box.installs == [] and box.restarted == []
    record = docker_patch_record.read_record(paths)
    assert record["result"] == "deferred" and record["night"] == NIGHT
    assert "shop (not regenerated by the upgrade" in record["detail"]
    assert "`prod-deploy shop --redeploy`" in record["detail"]
    waiting = [t for t, _b, _p in box.alerts if "waiting for projects" in t]
    assert waiting == ["Docker patch waiting for projects to be redeployed"]  # once a night


def test_the_docker_patch_proceeds_once_the_project_is_regenerated(paths, box: Box) -> None:  # noqa: F811
    _pending_shop(paths)
    assert _run(paths) == 0 and box.installs == []
    _stamped_overlay(paths, "shop")
    assert _run(paths) == 0
    assert box.installs == [(TARGETS, False)]


def test_an_overlay_at_this_generation_does_not_hold_the_patch(paths, box: Box) -> None:  # noqa: F811
    """Pending (another release wrote it), but under the same rules: health
    warns, the patch goes on."""
    _pending_shop(paths)
    _stamped_overlay(paths, "shop", release="0.12.0")
    assert regen_pending.pending(paths) == {"shop": RUNNING}
    assert _run(paths) == 0 and box.installs == [(TARGETS, False)]


def test_docker_patch_now_goes_ahead_saying_so(paths, box: Box, capsys) -> None:  # noqa: F811
    _pending_shop(paths)
    assert docker_patch.run_now(paths) == 0
    assert box.installs == [(TARGETS, False)]
    err = capsys.readouterr().err
    assert "WARNING: patching anyway (docker-patch --now)" in err and "shop" in err


def test_an_interrupted_run_recovers_with_a_project_pending(paths, box: Box) -> None:  # noqa: F811
    _pending_shop(paths)
    docker_patch_record.record(paths, NIGHT, "running", "installing",
                               changes={n: (PREVIOUS[n], TARGETS[n]) for n in TARGETS},
                               in_progress=True)
    assert _run(paths, IN_WINDOW.replace(minute=45)) == 0
    assert box.installs == [(TARGETS, False)] and len(box.restarted) == 2
    assert docker_patch_record.read_record(paths)["result"] == "patched"


def test_the_docker_patch_proceeds_with_none_pending(paths, box: Box) -> None:  # noqa: F811
    assert _run(paths) == 0 and box.installs == [(TARGETS, False)]
