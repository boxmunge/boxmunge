# SPDX-License-Identifier: Apache-2.0
"""The weekly run and its turns, the records, the alert, the health row and
the command (recovery.schedule, evidence, alerts; health_checks.recovery;
commands.rehearse_cmd)."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.backup_evidence import record_synced
from boxmunge.commands import rehearse_cmd
from boxmunge.commands.smoke_result import SmokeResult
from boxmunge.docker_run import DockerError
from boxmunge.health_checks.recovery import check_recovery, summary
from boxmunge.project_registry import register_project_locked, remove_project
from boxmunge.recovery import (
    COULD_NOT_RUN, DEFERRED, FAILED, MISSING, OUTCOMES, PASSED, SKIPPED, cleanup, evidence, switch,
)
from boxmunge.recovery.schedule import run_scheduled, tick
from boxmunge.restore_safety import RestoreError
from boxmunge.state import StateError
from boxmunge.system_container import SystemContainerError
from tests.recovery_helpers import OK, World, fails, world  # noqa: F401

BAD = SmokeResult("critical", "no orders table")


def scheduled(world: World):  # noqa: F811
    return run_scheduled(world.paths, echo=lambda _line: None)


def result(outcome: str, **over):
    return {"outcome": outcome, "cause": None, "reason": "why", "trigger": "manual",
            "snapshot": {"name": "n", "at": "2026-12-01T00:00:00+00:00", "newest": True},
            "coverage": evidence.WITH_CHECKS, **over}


# -- turns --------------------------------------------------------------------

def test_one_project_a_run_in_turn(world: World, monkeypatch) -> None:  # noqa: F811
    for project in ("blog", "shop", "wiki"):
        world.add(project)
    clock = [evidence.now()]
    monkeypatch.setattr(evidence, "now", lambda: clock[0])
    seen = []
    for _ in range(4):
        clock[0] += timedelta(days=7)
        scheduled(world)
        seen.append(next(p for p in ("blog", "shop", "wiki")
                         if evidence.load(world.paths, p).get("tried_at")
                         == clock[0].isoformat()))
    assert seen == ["blog", "shop", "wiki", "blog"]


def test_nothing_runs_when_off_or_without_an_off_site_backup(world: World) -> None:  # noqa: F811
    assert scheduled(world) is None
    world.add()
    switch.set_box(world.paths, False)
    assert scheduled(world) is None
    switch.set_box(world.paths, True)
    world.paths.config_file.write_text("hostname: box.example.com\n")
    assert scheduled(world) is None and world.events == []


@pytest.mark.parametrize("backup", [{"type": "none"}, None])
def test_a_project_without_a_backup_by_choice_has_no_turn(
        world: World, cli, backup) -> None:  # noqa: F811
    """A sync of all projects records itself for every deployed one."""
    world.add("shop")
    world.add("site")
    _set_backup(world, "site", backup)
    world.paths.project_backup_state("site").unlink()
    world.remote.pop("site")
    record_synced(world.paths, ["shop", "site"], evidence.now())
    assert evidence.rotation(world.paths) == (["shop"], {})
    switch.set_project(world.paths, "shop", False)
    assert scheduled(world) is None
    assert row(world).status == "ok" and world.alerts == []
    assert "no backup of site has been copied off-site yet" in cli("site")[1]
    assert world.last("site")["outcome"] == SKIPPED and world.alerts == []


def test_a_project_synced_before_its_first_backup_waits_for_it(world: World) -> None:  # noqa: F811
    world.add("shop")
    world.paths.project_backup_state("shop").unlink()
    record_synced(world.paths, ["shop"], evidence.now())
    assert evidence.rotation(world.paths) == ([], {})
    world.back_up("shop", evidence.now())
    assert evidence.rotation(world.paths) == (["shop"], {})


def test_a_project_that_stops_keeping_backups_has_no_turn_and_no_warning(
        world: World) -> None:  # noqa: F811
    world.add("shop")
    world.remote.clear()
    assert world.run()["last"]["outcome"] == MISSING and row(world).status == "warn"
    _set_backup(world, "shop", {"type": "none"})
    assert evidence.rotation(world.paths) == ([], {}) and row(world).status == "ok"


def test_a_project_whose_manifest_cannot_be_read_keeps_its_turn(world: World) -> None:  # noqa: F811
    world.add("shop")
    world.paths.project_manifest("shop").write_text("{")
    assert evidence.rotation(world.paths) == (["shop"], {})


def test_a_plugin_with_data_has_no_turn_and_is_skipped_by_hand(
        world: World, cli, monkeypatch) -> None:  # noqa: F811
    """The platform archives its volume; no restore command puts it back."""
    world.add("shop")
    world.add("dash")
    _set_backup(world, "dash", None)
    plugins = {"dash": SimpleNamespace(data_limit_bytes=1024)}
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda _paths: plugins)
    assert evidence.rotation(world.paths) == (["shop"], {})
    assert "dash is a plugin" in cli("dash")[1]
    assert world.last("dash")["outcome"] == SKIPPED and "failure" not in evidence.load(
        world.paths, "dash")
    assert row(world).status == "ok" and world.alerts == []


def _set_backup(world: World, project: str, backup: dict | None) -> None:  # noqa: F811
    path = world.paths.project_manifest(project)
    manifest = yaml.safe_load(path.read_text())
    manifest.pop("backup")
    path.write_text(yaml.safe_dump(manifest | ({"backup": backup} if backup else {})))


def test_it_is_on_until_turned_off(world: World) -> None:  # noqa: F811
    assert switch.load(world.paths).on
    world.paths.rehearsal_schedule.write_text('{"on": "no"}')
    with pytest.raises(StateError):
        switch.load(world.paths)
    world.paths.rehearsal_schedule.write_text('{"off": ["shop"]}')
    with pytest.raises(StateError):
        switch.load(world.paths)


@pytest.mark.parametrize("damaged", ["project_recovery_state", "project_backup_state"])
def test_a_damaged_record_holds_up_its_own_project_alone(
        world: World, cli, monkeypatch, damaged) -> None:  # noqa: F811
    for project in ("blog", "shop", "wiki"):
        world.add(project)
    clock = [evidence.now()]
    monkeypatch.setattr(evidence, "now", lambda: clock[0])
    world.run("wiki")
    clock[0] += timedelta(minutes=1)                          # shop's run is the later one
    evidence.begin(world.paths, "wiki", evidence.MANUAL)
    state = getattr(world.paths, damaged)("blog")
    state.parent.mkdir(exist_ok=True)
    state.write_text("{")
    code, said = cli("shop")                                  # by hand
    assert code == 0 and "blog" not in said
    code, said = cli("--scheduled")                           # blog's turn would be first
    assert code == 0 and "rehearse: wiki\n" in said
    assert f"blog has no turn: Cannot read state file {state}" in said
    code, said = cli("schedule")
    assert code == 0 and "next: shop, wiki\n" in said and str(state) in said
    found = row(world)
    assert found.status == "warn" and str(state) in found.detail
    evidence.begin(world.paths, "wiki", evidence.MANUAL)      # killed
    tick(world.paths)
    assert world.last("wiki")["cause"] == "interrupted"
    assert state.read_text() == "{"
    # The last project the schedule could take: the timer's run says what is wrong.
    switch.set_project(world.paths, "shop", False)
    switch.set_project(world.paths, "wiki", False)
    code, said = cli("--scheduled")
    assert code == 1 and str(state) in said
    # Turned off, it is no reason for the timer to fail.
    switch.set_project(world.paths, "blog", False)
    assert cli("--scheduled")[0] == 0


def test_a_run_reads_no_other_projects_record(world: World, monkeypatch) -> None:  # noqa: F811
    world.add("blog")
    world.add("shop")
    read, load = [], evidence.load
    monkeypatch.setattr(evidence, "load", lambda paths, p: read.append(p) or load(paths, p))
    world.run("shop")
    assert set(read) == {"shop"}


# -- one project's switch -----------------------------------------------------

def test_a_project_turned_off_has_no_turn_and_the_others_keep_theirs(world: World) -> None:  # noqa: F811
    world.add("blog")
    world.add("shop")
    switch.set_project(world.paths, "blog", False)
    switch.set_box(world.paths, False)
    switch.set_box(world.paths, True)       # the box's switch leaves a project's alone
    assert evidence.rotation(world.paths) == (["shop"], {})
    for _ in range(2):
        scheduled(world)
    assert evidence.load(world.paths, "blog") == {}
    assert evidence.load(world.paths, "shop")["last"]["outcome"] == PASSED
    switch.set_project(world.paths, "shop", False)
    assert scheduled(world) is None
    switch.set_project(world.paths, "blog", True)
    assert evidence.rotation(world.paths) == (["blog"], {})


def test_a_project_turned_off_never_warns_and_is_said_to_be_off(world: World) -> None:  # noqa: F811
    world.add("blog")
    world.add("shop")
    world.run("blog")
    world.smoke = BAD
    world.run("shop")
    later = evidence.now() + timedelta(days=22)
    assert "shop: " in row(world).detail and row(world).status == "warn"
    switch.set_project(world.paths, "shop", False)
    good = row(world)
    assert good.status == "ok"
    assert "shop: the weekly rehearsal is off for it; last result failed" in good.detail
    stale = row(world, now=later)            # one project left: 21 days, not 28
    assert f"blog: no rehearsal has passed since {evidence.now():%Y-%m-%d}" in stale.detail
    assert "shop: the weekly rehearsal is off for it" in stale.detail
    switch.set_project(world.paths, "blog", False)
    assert row(world, now=later).status == "ok"
    world.smoke = OK
    assert world.run("shop")["last"]["outcome"] == PASSED     # by hand


def test_a_new_project_never_starts_with_an_old_ones_switch_or_record(
        world: World) -> None:  # noqa: F811
    def dirty() -> None:
        evidence.finish(world.paths, "shop", result(PASSED))
        switch.set_project(world.paths, "shop", False)
        switch.set_project(world.paths, "blog", False)

    registry = world.paths.state / "projects.txt"
    registry.write_text("blog\nshop\n")
    dirty()
    register_project_locked("shop", world.paths)              # already there: the same project
    assert set(switch.load(world.paths).off) == {"blog", "shop"}
    remove_project("shop", world.paths)
    assert set(switch.load(world.paths).off) == {"blog"}
    assert evidence.load(world.paths, "shop") == {}
    dirty()                                                   # left by something else
    register_project_locked("shop", world.paths)
    assert set(switch.load(world.paths).off) == {"blog"}
    assert evidence.load(world.paths, "shop") == {}


def test_a_damaged_switch_file_holds_up_no_registration(world: World) -> None:  # noqa: F811
    (world.paths.state / "projects.txt").write_text("blog\n")
    world.paths.rehearsal_schedule.write_text("{")
    register_project_locked("shop", world.paths)
    remove_project("shop", world.paths)
    assert world.paths.rehearsal_schedule.read_text() == "{"
    with pytest.raises(StateError):
        switch.set_project(world.paths, "blog", False)


# -- the record ---------------------------------------------------------------

@pytest.mark.parametrize("outcome", [o for o in OUTCOMES if o != PASSED])
def test_only_a_pass_moves_the_last_pass(world: World, outcome) -> None:  # noqa: F811
    world.add()
    evidence.finish(world.paths, "shop", result(PASSED))
    good = evidence.load(world.paths, "shop")["last_pass"]
    record = evidence.finish(world.paths, "shop", result(outcome))
    assert record["last_pass"] == good and record["last"]["outcome"] == outcome
    assert ("failure" in record) == (outcome in (FAILED, MISSING))


def test_a_failure_stands_until_a_pass(world: World) -> None:  # noqa: F811
    world.add()
    evidence.finish(world.paths, "shop", result(FAILED))
    for outcome in (COULD_NOT_RUN, DEFERRED, SKIPPED):
        assert evidence.finish(world.paths, "shop", result(outcome))["failure"]
    assert "failure" not in evidence.finish(world.paths, "shop", result(PASSED))


def test_a_pass_of_an_older_snapshot_is_only_its_own_result(world: World) -> None:  # noqa: F811
    old = world.add(at=evidence.now() - timedelta(days=2))
    world.back_up("shop", evidence.now() - timedelta(hours=5))
    record = world.run(snapshot=old)
    assert record["last"]["outcome"] == PASSED and "last_pass" not in record
    assert "older one" in " ".join(record["last"]["limitations"])
    world.smoke = BAD
    failure = world.run()["failure"]
    world.smoke = OK
    record = world.run(snapshot=old)
    assert record["last"]["outcome"] == PASSED and record["last"]["snapshot"]["name"] == old
    assert record["failure"] == failure and "last_pass" not in record
    assert "no orders table" in row(world).detail and row(world).status == "warn"
    record = world.run()
    assert "failure" not in record and record["last_pass"]["snapshot"]["name"] != old
    good = record["last_pass"]
    assert world.run(snapshot=old)["last_pass"] == good


def test_a_failure_of_an_older_snapshot_is_only_its_own_result(
        world: World, cli) -> None:  # noqa: F811
    old = world.add(at=evidence.now() - timedelta(days=2))
    world.back_up("shop", evidence.now() - timedelta(hours=5))
    good = world.run()["last_pass"]
    before = row(world)
    world.smoke = BAD
    code, said = cli("shop", "--snapshot", old)
    assert code == 1 and "FAILED: shop" in said and "no orders table" in said
    record = evidence.load(world.paths, "shop")
    assert record["last"]["outcome"] == FAILED and record["last"]["snapshot"]["name"] == old
    assert "failure" not in record and record["last_pass"] == good
    assert row(world) == before
    failure = world.run()["failure"]
    world.smoke = SmokeResult("critical", "another reason")
    assert world.run(snapshot=old)["failure"] == failure      # and one that stands is not reworded


@pytest.mark.parametrize("outcome", [PASSED, FAILED, COULD_NOT_RUN])
def test_a_run_of_an_older_snapshot_is_not_the_projects_turn(
        world: World, monkeypatch, outcome) -> None:  # noqa: F811
    clock = [evidence.now()]
    monkeypatch.setattr(evidence, "now", lambda: clock[0])
    old = world.add("blog", at=clock[0] - timedelta(days=2))
    world.back_up("blog", clock[0] - timedelta(hours=5))
    world.add("shop")
    world.run("blog")                                         # a pass,
    world.smoke = BAD
    world.run("blog")                                         # a failure that stands,
    image = world.images["web"]
    world.images["web"] = None
    for _ in range(2):                                        # and two that showed nothing
        world.run("blog")
    clock[0] += timedelta(days=1)
    world.run("shop")
    before = evidence.load(world.paths, "blog")
    assert before["not_run"] == 2 and before["failure"] and before["last_pass"]
    clock[0] += timedelta(days=1)
    if outcome != COULD_NOT_RUN:
        world.images["web"] = image
    world.smoke = OK if outcome == PASSED else BAD
    after = world.run("blog", snapshot=old)
    assert after["last"]["outcome"] == outcome and after["last"]["snapshot"]["name"] == old
    assert {**after, "last": None} == {**before, "last": None}
    world.images["web"], world.smoke = image, OK
    clock[0] += timedelta(days=1)
    record = scheduled(world)
    assert record["last_pass"]["at"] == clock[0].isoformat()
    assert world.last("blog")["at"] == clock[0].isoformat(), "it was next in line"


def test_the_row_gives_no_older_snapshots_result_as_the_reason(world: World) -> None:  # noqa: F811
    old = world.add(at=evidence.now() - timedelta(days=2))
    world.back_up("shop", evidence.now() - timedelta(hours=5))
    world.memory(1)
    world.run()
    world.run()
    assert "2 times in a row: " in row(world).detail
    world.memory(8 * 1024 ** 2)
    assert world.run(snapshot=old)["last"]["outcome"] == PASSED
    assert row(world).status == "warn" and row(world).detail.endswith("2 times in a row")


@pytest.mark.parametrize("runs", [0, 1])
def test_a_snapshot_name_that_is_not_there_is_refused(world: World, cli, runs) -> None:  # noqa: F811
    world.add()
    for _ in range(runs):
        world.run()
    state = world.paths.project_recovery_state("shop")
    known, before = state.read_bytes() if runs else None, row(world)
    code, said = cli("shop", "--snapshot", "shop-2020-01-01T000000.tar.gz.age")
    assert code == 2 and "shop-2020-01-01T000000.tar.gz.age is not on the off-site remote" in said
    assert (state.read_bytes() if state.exists() else None) == known
    assert row(world) == before and world.alerts == []
    assert cleanup.left_over(world.paths) == [] and world.events.count("create") == runs


def test_the_newest_left_does_not_stand_in_for_a_copy_that_is_gone(world: World) -> None:  # noqa: F811
    old = world.add(at=evidence.now() - timedelta(days=2))
    gone = world.back_up("shop", evidence.now() - timedelta(hours=5))
    del world.remote["shop"][gone]
    assert world.run()["last"]["outcome"] == MISSING
    record = world.run(snapshot=old)
    assert record["last"]["outcome"] == PASSED
    assert record["failure"]["outcome"] == MISSING and "last_pass" not in record


def test_the_newest_snapshot_named_counts_as_the_newest(world: World) -> None:  # noqa: F811
    assert world.run(snapshot=world.add())["last_pass"]


def test_a_damaged_record_is_not_a_new_one(world: World) -> None:  # noqa: F811
    world.add()
    state = world.paths.project_recovery_state("shop")
    state.parent.mkdir(exist_ok=True)
    for text in ("{", '{"last": {"outcome": "good", "at": "2026-12-01T00:00:00+00:00"}}',
                 '{"last_pass": {"at": "2026-12-01T00:00:00"}}'):
        state.write_text(text)
        with pytest.raises(StateError):
            world.run()
        assert state.read_text() == text
        assert check_recovery(world.paths).status == "warn"


# -- the alert ----------------------------------------------------------------

def test_one_alert_for_a_failure_and_one_when_it_passes_again(world: World) -> None:  # noqa: F811
    world.add()
    world.smoke = BAD
    scheduled(world)
    scheduled(world)
    assert [(t, p) for t, _b, p in world.alerts] == [
        ("App checks failed on the restored backup: shop", 1)]
    assert "no orders table" in world.alerts[0][1]
    world.smoke = OK
    scheduled(world)
    scheduled(world)
    assert [t for t, _b, _p in world.alerts][1:] == ["Backup rehearsal passes again: shop"]


def _restore_fails(world: World) -> None:  # noqa: F811
    world.on["restore shop-rehearsal db load"] = fails(RestoreError("restore_command failed: no"))


def _unreadable(world: World) -> None:  # noqa: F811
    world.sealed = lambda *_a, **_k: fails(SystemContainerError("age: no identity matched"))()


def _checks_fail(world: World) -> None:  # noqa: F811
    world.smoke = BAD


def _dies(world: World) -> None:  # noqa: F811
    world.on["recreate"] = fails(DockerError("dependency failed to start"))
    world.health["db"] = {"running": False, "exit_code": 1}


@pytest.mark.parametrize("breaks, cause, restored", [
    (_unreadable, "snapshot", False), (_restore_fails, "restore", False),
    (_checks_fail, "checks", True), (_dies, "container", True)])
def test_the_alert_says_whether_the_backup_was_restored(
        world: World, breaks, cause, restored) -> None:  # noqa: F811
    world.add()
    breaks(world)
    scheduled(world)
    assert world.last()["cause"] == cause
    [(title, body, _priority)] = world.alerts
    if restored:
        assert title == "App checks failed on the restored backup: shop"
        assert "backup was restored, but the app's checks failed in the isolated copy" in body
        assert "needs another service or the internet fails there" in body
        assert "`boxmunge rehearse schedule off shop`" in body
    else:
        assert "schedule off" not in body
        assert title == "Backup could not be restored: shop"
        assert "could not be restored" in body and "was restored" not in body


def test_an_alert_no_channel_took_is_sent_again(world: World) -> None:  # noqa: F811
    world.add()
    world.remote.clear()
    world.delivers = False
    scheduled(world)
    world.delivers = True
    scheduled(world)
    scheduled(world)
    assert [t for t, _b, _p in world.alerts] == ["Off-site backup missing: shop"] * 2


def test_a_run_started_by_hand_or_that_showed_nothing_alerts_nobody(world: World) -> None:  # noqa: F811
    world.add()
    world.smoke = BAD
    world.run()
    assert world.alerts == []
    evidence.finish(world.paths, "shop", result(PASSED))
    world.on["lsjson"] = fails(SystemContainerError("no route"))
    scheduled(world)
    assert world.alerts == []


# -- health -------------------------------------------------------------------

def row(world: World, **kw):  # noqa: F811
    found = check_recovery(world.paths, **kw)
    assert found.status in ("ok", "warn"), "never an error"
    return found


def test_the_row_through_a_projects_life(world: World) -> None:  # noqa: F811
    world.add()
    assert row(world).detail == "no rehearsal of the newest backup has passed yet"
    world.run()
    good = row(world)
    assert good.status == "ok" and "restored on" in good.detail and "checks passed" in good.detail
    world.smoke = BAD
    world.run()
    bad = row(world)
    assert bad.status == "warn" and "no orders table" in bad.detail and "restored on" in bad.detail


def test_without_an_off_site_backup_there_is_no_row_to_show(world: World) -> None:  # noqa: F811
    world.paths.config_file.write_text("hostname: box.example.com\n")
    assert summary(world.paths) is None and row(world).status == "ok"


def test_runs_that_show_nothing_warn_from_the_second(world: World) -> None:  # noqa: F811
    world.add()
    world.memory(1)
    world.run()
    assert row(world).status == "ok"
    world.run()
    assert "2 times in a row" in row(world).detail and row(world).status == "warn"


def test_a_pass_grows_stale_only_while_the_schedule_is_on(world: World) -> None:  # noqa: F811
    world.add()
    world.run()
    now = evidence.now()
    assert row(world, now=now + timedelta(days=20)).status == "ok"
    assert "no rehearsal has passed since" in row(world, now=now + timedelta(days=22)).detail
    switch.set_box(world.paths, False)
    off = row(world, now=now + timedelta(days=22))
    assert off.status == "ok" and "the weekly rehearsal is off" in off.detail


def test_a_copy_left_behind_warns_unless_a_run_is_going(world: World) -> None:  # noqa: F811
    world.add()
    cleanup.new_run(world.paths, "shop")
    assert "not cleared up" in row(world).detail
    evidence.begin(world.paths, "shop", evidence.MANUAL)
    assert row(world).status == "ok"


def test_the_line_for_some_projects_says_nothing_of_the_others(world: World) -> None:  # noqa: F811
    for project in ("blog", "shop", "wiki"):
        world.add(project)
    world.run("blog")
    world.smoke = BAD
    world.run("shop")
    switch.set_project(world.paths, "wiki", False)
    cleanup.new_run(world.paths, "shop")

    def line(*projects, **kw):
        return summary(world.paths, projects=projects, **kw)
    blog = line("blog")
    assert blog.status == "ok" and blog.detail.startswith("blog: restored on")
    assert not any(word in blog.detail for word in ("shop", "wiki", "orders", "not cleared"))
    assert "no orders table" in line("shop").detail and "blog" not in line("shop").detail
    assert line("wiki").detail.startswith("wiki: the weekly rehearsal is off for it")
    # Two projects take turns: the limit is the box's, and gives no number away.
    now = evidence.now()
    assert line("blog", now=now + timedelta(days=27)).status == "ok"
    late = line("blog", now=now + timedelta(days=29))
    assert late.status == "warn" and "28" not in late.detail.replace(f"{now:%Y-%m-%d}", "")
    # Another project's damaged records change nothing; its own say no path.
    world.paths.project_recovery_state("shop").write_text("{")
    world.paths.project_backup_state("shop").write_text("{")
    assert line("blog") == blog
    assert line("shop").status == "warn" and "/" not in line("shop").detail
    both = line("blog", "shop").detail                        # its own others are still told
    assert "shop: its record cannot be read" in both and "/" not in both


# -- the command --------------------------------------------------------------

@pytest.fixture
def cli(world: World, monkeypatch, capsys):  # noqa: F811
    monkeypatch.setattr(rehearse_cmd, "BoxPaths", lambda: world.paths)

    def call(*args: str) -> tuple[int, str]:
        with pytest.raises(SystemExit) as e:
            rehearse_cmd.cmd_rehearse(list(args))
        said = capsys.readouterr()
        return e.value.code, said.out + said.err
    return call


def test_exit_codes_tell_a_failure_from_a_run_that_showed_nothing(world: World, cli) -> None:  # noqa: F811
    world.add()
    code, said = cli("shop")
    assert code == 0 and "PASSED: shop" in said and "not shown: the copy had no way out" in said
    world.smoke = BAD
    code, said = cli("shop")
    assert code == 1 and "web smoke test: FAILED: no orders table" in said
    world.on["lsjson"] = fails(SystemContainerError("no route"))
    code, said = cli("shop")
    assert code == 75 and "COULD NOT RUN: shop" in said
    with evidence.run_lock(world.paths):
        assert cli("shop")[0] == 75
    assert cli("nosuch")[0] == 2


def test_the_timers_run_exits_0_for_every_recorded_result(world: World, cli) -> None:  # noqa: F811
    world.add()
    world.smoke = BAD
    assert cli("--scheduled")[0] == 0
    world.paths.project_recovery_state("shop").write_text("{")
    assert cli("--scheduled")[0] == 1


def test_the_schedule_is_shown_and_set(world: World, cli) -> None:  # noqa: F811
    world.add()
    assert cli("schedule") == (0, "The weekly rehearsal is on.\n  one project a week, next: shop\n")
    assert cli("schedule", "off") == (0, "The weekly rehearsal is off.\n")
    assert not switch.load(world.paths).on
    assert cli("schedule", "on")[0] == 0 and switch.load(world.paths).on
    assert cli("schedule", "off", "nosuch")[0] == 2


def test_one_projects_schedule_is_shown_and_set(world: World, cli) -> None:  # noqa: F811
    world.add("blog")
    world.add("shop")
    assert cli("schedule", "off", "shop") == (
        0, "The weekly rehearsal is on.\n  off for: shop\n  one project a week, next: blog\n")
    assert cli("shop")[0] == 0               # by hand it still runs
    assert "off for: blog, shop\n  no other project" in cli("schedule", "off", "blog")[1]
    assert "off for: blog\n" in cli("schedule", "on", "shop")[1]
    world.paths.rehearsal_schedule.write_text("{")
    code, said = cli("schedule", "on", "blog")
    assert code == 1 and str(world.paths.rehearsal_schedule) in said
