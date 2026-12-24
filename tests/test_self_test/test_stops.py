# SPDX-License-Identifier: Apache-2.0
"""A self-test that is stopped on the way, or that cannot start: by an upgrade,
the box, its own time limit, another run, or a directory that is not its own."""
from __future__ import annotations

import re
import signal
import time
from datetime import timedelta
from pathlib import Path

import pytest

from boxmunge import self_test_alerts, self_test_schedule as sched
from boxmunge import self_test_record as rec
from boxmunge.commands import self_test_cmd as st
from boxmunge.commands.backup_cmd import BackupResult
from boxmunge.state import StateError, write_state
from tests.test_self_test.conftest import Stopped

ONE = "one"   # the unit fixture's invocation id


def _scheduled(paths) -> tuple[int, list]:
    slept = []
    return sched.run_scheduled(paths, sleep=slept.append), slept


def _killed(paths) -> None:
    rec.started(paths, rec.SCHEDULED)
    st._install_canary(st._canary_project_path(), paths.project_dir(st.CANARY_PROJECT))


def _log(paths) -> str:
    return "".join(f.read_text() for f in paths.logs.rglob("*") if f.is_file())


# -- the box or its owner ends a run -----------------------------------------------

def _stop(*_a, **_k):
    raise Stopped


def _stopped_run(paths, box, monkeypatch, where="attempt") -> None:
    def stop(*_a):
        raise Stopped
    box.healthy, box.rows = [True, True], [3, 0, 3]
    with monkeypatch.context() as m:
        if where == "attempt":
            m.setattr(st, "_step_backup", stop)
        else:
            box.docker_fails = "pull"
        with pytest.raises(Stopped):
            sched.run_scheduled(paths, sleep=stop)


@pytest.mark.parametrize("where", ["attempt", "between attempts"])
def test_a_run_stopped_by_its_time_limit_alerts_once(paths, box, root, sent, unit, monkeypatch,
                                                     where):
    _stopped_run(paths, box, monkeypatch, where)
    assert sent == []
    for _ in range(2):
        sched.alert_time_limit(paths)
    (title, body, _), = sent
    assert title == "Self-test could not run" and "Step time-limit" in body
    assert rec.load(paths)["alerted"]["outcome"] == "could_not_run"


def test_the_time_limit_again_says_still(paths, box, root, sent, unit, monkeypatch):
    for _ in range(2):
        _stopped_run(paths, box, monkeypatch)
        sched.alert_time_limit(paths)
    assert [title for title, *_ in sent] == ["Self-test could not run",
                                             "Self-test still cannot run"]


@pytest.mark.parametrize("state", [
    pytest.param({"Result": "exit-code"}, id="owner's stop"),
    pytest.param({"Result": "success", "ActiveState": "inactive"}, id="owner's stop, by signal"),
    pytest.param({"Result": "success", "ActiveState": "inactive", "InvocationID": ""},
                 id="shutdown"),
    pytest.param({"InvocationID": "two"}, id="another start"),
])
def test_a_stop_by_the_owner_or_a_shutdown_is_quiet(paths, box, root, sent, unit, monkeypatch,
                                                    state):
    _stopped_run(paths, box, monkeypatch)
    unit.update(state)
    sched.alert_time_limit(paths)
    assert sent == [] and "scheduled" not in rec.load(paths)


def test_a_run_still_cleaning_up_is_judged_when_it_ends(paths, box, root, sent, unit, monkeypatch):
    _stopped_run(paths, box, monkeypatch)
    unit["ActiveState"] = "deactivating"
    sched.alert_time_limit(paths)
    assert sent == []
    unit["ActiveState"] = "failed"
    sched.alert_time_limit(paths)
    assert len(sent) == 1


def test_no_answer_from_systemd_is_an_error_and_asked_again(paths, box, root, sent, unit,
                                                            monkeypatch):
    _stopped_run(paths, box, monkeypatch)
    del unit["Result"]
    with pytest.raises(RuntimeError, match="did not report"):
        sched.alert_time_limit(paths)
    assert sent == [] and "scheduled" in rec.load(paths)


@pytest.mark.parametrize("end", ["pass", "fail", "skip"])
def test_a_run_that_reached_its_end_leaves_nothing_to_judge(paths, box, root, sent, unit, end):
    box.restore = int(end == "fail")
    if end == "skip":
        paths.probation.parent.mkdir(parents=True, exist_ok=True)
        paths.probation.write_text("{}")
    _scheduled(paths)
    assert "scheduled" not in rec.load(paths)
    alerts = len(sent)
    sched.alert_time_limit(paths)
    assert len(sent) == alerts == int(end == "fail")


@pytest.mark.parametrize("result, says", [("timeout", "Step time-limit"),
                                          ("oom-kill", "Step out-of-memory")])
def test_what_the_box_ended_is_named(paths, box, root, sent, unit, monkeypatch, result, says):
    _stopped_run(paths, box, monkeypatch)
    unit["Result"] = result
    for _ in range(2):
        sched.alert_time_limit(paths)
    (_, body, _), = sent
    assert says in body
    result = rec.load(paths)["result"]
    assert (result["outcome"], f"Step {result['step']}") == ("could_not_run", says)
    assert rec.load(paths)["not_run_count"] == 1, "in place of the run's own `interrupted`"


@pytest.mark.parametrize("result, step", [("timeout", "time-limit"), ("oom-kill", "out-of-memory")])
def test_a_run_the_box_ended_before_it_wrote_anything(paths, root, sent, unit, result, step):
    unit["Result"] = result
    for _ in range(3):
        sched.tick(paths)
        sched.alert_time_limit(paths)
    (title, body, _), = sent
    record = rec.load(paths)
    assert title == "Self-test could not run" and f"Step {step}" in body
    assert (record["result"]["step"], record["not_run_count"]) == (step, 1)
    assert "scheduled" not in record and record["settled"] == ONE
    unit["InvocationID"] = "two"   # it happens again a week later
    sched.alert_time_limit(paths)
    assert len(sent) == 2 and rec.load(paths)["not_run_count"] == 2


@pytest.mark.parametrize("state", [
    {"Result": "exit-code"}, {"Result": "signal"}, {"ActiveState": "activating"},
    {"ActiveState": "inactive", "Result": "success", "InvocationID": ""},
])
def test_an_unknown_start_the_box_did_not_end_is_left_alone(paths, root, sent, unit, state):
    unit.update(state)
    sched.alert_time_limit(paths)
    assert rec.load(paths) == {} and sent == []


def test_a_run_killed_after_its_end_was_recorded_is_not_judged(paths, box, root, sent, unit):
    _scheduled(paths)
    unit["Result"] = "oom-kill"
    sched.alert_time_limit(paths)
    assert rec.load(paths)["result"]["outcome"] == "passed" and sent == []


def test_a_later_runs_result_is_not_replaced(paths, box, root, sent, unit, monkeypatch):
    _stopped_run(paths, box, monkeypatch)
    box.healthy, box.rows = [True, True], [3, 0, 3]
    assert st.run_self_test(paths) == 0
    sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert record["result"]["outcome"] == "passed" and record["not_run_count"] == 0
    assert sent == [] and "scheduled" not in record


def _killed_after_its_verdict(paths, monkeypatch) -> None:
    """Its result was kept, and it ended before it could alert."""
    with monkeypatch.context() as m:
        m.setattr(sched.self_test_cmd, "show", _stop)
        with pytest.raises(Stopped):
            sched.run_scheduled(paths)
    assert "scheduled" in rec.load(paths)


def test_a_failed_restore_the_run_could_not_alert_is_alerted(paths, box, root, sent, unit,
                                                             monkeypatch):
    box.restore = 1
    _killed_after_its_verdict(paths, monkeypatch)
    found = rec.load(paths)
    for _ in range(2):
        sched.tick(paths)
        sched.alert_time_limit(paths)
    (title, body, _), = sent
    assert title == "Self-test failed: backup or restore"
    assert f"Step {found['result']['step']}: {found['result']['reason']}" in body
    assert "time limit" not in body
    record = rec.load(paths)
    assert record["result"] == found["result"] and record["not_run_count"] == 0
    assert record["alerted"]["outcome"] == "restore_failed" and "scheduled" not in record


def test_that_alert_is_sent_again_until_it_is_delivered(paths, box, root, sent, unit, monkeypatch):
    box.restore = 1
    _killed_after_its_verdict(paths, monkeypatch)
    monkeypatch.setattr(self_test_alerts, "has_channel", lambda _paths: True)
    with monkeypatch.context() as m:
        m.setattr(self_test_alerts, "notify", lambda *_a, **_k: False)
        for _ in range(2):
            sched.alert_time_limit(paths)
    assert "scheduled" in rec.load(paths)
    for _ in range(2):
        sched.alert_time_limit(paths)
    assert [title for title, *_ in sent] == ["Self-test failed: backup or restore"]
    assert "scheduled" not in rec.load(paths) and rec.load(paths)["not_run_count"] == 0


@pytest.mark.parametrize("later", ["pass", "fail"])
def test_a_later_result_ends_the_alert_of_a_failed_restore(paths, box, root, sent, unit,
                                                           monkeypatch, later):
    """A run by hand: whoever started it sees how it ended."""
    box.restore = 1
    _killed_after_its_verdict(paths, monkeypatch)
    box.healthy, box.rows, box.restore = [True, True], [3, 0, 3], int(later == "fail")
    assert st.run_self_test(paths) == box.restore
    sched.alert_time_limit(paths)
    assert sent == [] and "scheduled" not in rec.load(paths)


def test_a_pass_the_run_recorded_is_not_contradicted(paths, box, root, sent, unit, monkeypatch):
    _killed_after_its_verdict(paths, monkeypatch)
    sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert record["result"]["outcome"] == "passed" and "scheduled" not in record
    assert sent == [] and "the result already recorded stands" in _log(paths)
    assert "Weekly self-test not finished" not in _log(paths)


def test_a_pass_before_the_alert_was_delivered_ends_the_retries(paths, box, root, unit,
                                                                monkeypatch):
    tried = []
    monkeypatch.setattr(self_test_alerts, "has_channel", lambda _paths: True)
    monkeypatch.setattr(self_test_alerts, "notify", lambda *a, **_k: tried.append(a))
    _stopped_run(paths, box, monkeypatch)
    sched.alert_time_limit(paths)
    assert len(tried) == 1 and "scheduled" in rec.load(paths)
    box.healthy, box.rows = [True, True], [3, 0, 3]
    assert st.run_self_test(paths) == 0
    sched.alert_time_limit(paths)
    assert len(tried) == 1 and "scheduled" not in rec.load(paths)


def test_a_run_that_wrote_no_entry_is_dated_by_its_start(paths, box, root, sent, unit,
                                                         monkeypatch):
    began = rec.now_utc().replace(microsecond=0) - timedelta(minutes=4)
    write_state(paths.self_test_state, {"first_at": rec.stamp(began - timedelta(days=1))})
    unit["ExecMainStartTimestamp"] = f"@{int(began.timestamp())}"
    _killed(paths)
    sched.tick(paths)            # keeps "interrupted", a moment before the entry is made
    monkeypatch.setattr(rec, "now_utc", lambda at=rec.now_utc() + timedelta(seconds=2): at)
    sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert (record["result"]["step"], record["not_run_count"]) == ("time-limit", 1)
    (_, body, _), = sent
    assert f"the run of {rec.stamp(began)} was still going" in body


@pytest.mark.parametrize("name", ["ExecMainStartTimestamp", "InactiveEnterTimestamp"])
@pytest.mark.parametrize("value", ["", "Tue 2026-12-22 13:40:00 UTC"])
def test_a_start_systemd_cannot_date_is_an_error_and_asked_again(paths, root, sent, unit,
                                                                 name, value):
    known, unit[name] = unit[name], value
    rec.begin_watch(paths)
    before = rec.load(paths)
    with pytest.raises(RuntimeError, match=name):   # check-all reports it
        sched.alert_time_limit(paths)
    assert rec.load(paths) == before and sent == []
    unit[name] = known
    sched.alert_time_limit(paths)
    assert len(sent) == 1


def test_a_failure_from_before_the_record_began_is_settled_quietly(paths, root, sent, unit):
    an_hour_ago = int(rec.now_utc().timestamp()) - 3600
    unit.update(ExecMainStartTimestamp=f"@{an_hour_ago - 60}",
                InactiveEnterTimestamp=f"@{an_hour_ago}")
    for _ in range(2):
        sched.tick(paths)
        sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert sent == [] and record.keys() == {"first_at", "settled"} and record["settled"] == ONE


@pytest.mark.parametrize("entry", [None, "two"])
def test_the_result_of_one_run_is_never_kept_for_another(paths, entry):
    if entry:
        rec.scheduled_began(paths, entry)
    else:
        rec.begin_watch(paths)
    before = rec.load(paths)
    assert rec.ended_by_box(paths, ONE, "time-limit", "why") is None
    assert rec.load(paths) == before


@pytest.mark.parametrize("ends", [False, True])
def test_a_run_that_begins_during_the_tick_is_left_alone(paths, root, sent, unit, monkeypatch,
                                                         ends):
    enter = rec.scheduled_unwritten

    def and_a_new_run_begins(*args):
        enter(*args)
        rec.scheduled_began(paths, "two")
        if ends:
            rec.scheduled_over(paths, "two")
    monkeypatch.setattr(rec, "scheduled_unwritten", and_a_new_run_begins)
    rec.begin_watch(paths)
    sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert record.get("scheduled", {}).get("invocation") == (None if ends else "two")
    assert "result" not in record and sent == []


def test_a_retried_alert_counts_the_run_once(paths, box, root, unit, monkeypatch):
    monkeypatch.setattr(self_test_alerts, "has_channel", lambda _paths: True)
    monkeypatch.setattr(self_test_alerts, "notify", lambda *_a, **_k: False)
    _stopped_run(paths, box, monkeypatch, "between attempts")
    for _ in range(3):
        sched.alert_time_limit(paths)
    assert rec.load(paths)["not_run_count"] == 2, "the attempt's own, and the run's"


def test_an_undelivered_alert_is_sent_again(paths, box, root, sent, unit, monkeypatch):
    delivered = self_test_alerts.notify
    _stopped_run(paths, box, monkeypatch)
    monkeypatch.setattr(self_test_alerts, "has_channel", lambda _paths: True)
    monkeypatch.setattr(self_test_alerts, "notify", lambda *_a, **_k: False)
    sched.alert_time_limit(paths)
    assert "scheduled" in rec.load(paths) and "retrying on the next tick" in _log(paths)
    monkeypatch.setattr(self_test_alerts, "notify", delivered)
    for _ in range(2):
        sched.alert_time_limit(paths)
    assert len(sent) == 1 and "scheduled" not in rec.load(paths)


def test_an_alert_no_channel_takes_is_given_up_after_a_day(paths, box, root, unit, monkeypatch):
    tried = []
    monkeypatch.setattr(self_test_alerts, "has_channel", lambda _paths: True)
    monkeypatch.setattr(self_test_alerts, "notify", lambda *a, **_k: tried.append(a))
    _stopped_run(paths, box, monkeypatch)
    began = rec.when(rec.load(paths)["scheduled"]["at"])
    for hours in (1, 23, 24, 25, 26):
        monkeypatch.setattr(rec, "now_utc", lambda at=began + timedelta(hours=hours): at)
        sched.alert_time_limit(paths)
    assert len(tried) == 3 and "scheduled" not in rec.load(paths)
    assert _log(paths).count("not delivered in 24 hours") == 1


def test_with_no_channel_the_alert_is_tried_once(paths, box, root, unit, monkeypatch):
    """The real notify, on a box whose boxmunge.yml names no channel."""
    from boxmunge.notify import notify
    tried = []

    def counted(*args, **kwargs):
        tried.append(args)
        return notify(*args, **kwargs)
    monkeypatch.setattr(self_test_alerts, "notify", counted)
    _stopped_run(paths, box, monkeypatch)
    for _ in range(3):
        sched.alert_time_limit(paths)
    assert len(tried) == 1 and "scheduled" not in rec.load(paths)
    assert _log(paths).count("Weekly self-test not finished") == 1


def test_an_alert_that_went_out_and_an_entry_that_stays_is_an_error(
        paths, box, root, sent, unit, monkeypatch):
    def full(*_a):
        raise OSError(28, "No space left on device")
    _stopped_run(paths, box, monkeypatch)
    monkeypatch.setattr(rec, "scheduled_over", full)
    with pytest.raises(OSError):   # check-all reports it
        sched.alert_time_limit(paths)
    assert len(sent) == 1


# -- an upgrade stops a scheduled run ----------------------------------------------

def _upgrade_stops(paths, invocation=ONE) -> None:
    """What scripts/boxmunge-upgrade.d/selftest.sh writes before its stop."""
    paths.self_test_stopped.parent.mkdir(parents=True, exist_ok=True)
    paths.self_test_stopped.write_text(f"{invocation}\n")


def _assert_made_way(paths, sent) -> None:
    record = rec.load(paths)
    assert "an upgrade or rollback started" in record["skipped"]["reason"]
    assert not {"result", "running", "scheduled", "not_run_count"} & record.keys()
    assert sent == []


def test_a_run_an_upgrade_stops_is_a_skip(paths, box, root, sent, unit, monkeypatch):
    _upgrade_stops(paths)
    _stopped_run(paths, box, monkeypatch)
    assert len(box.downs) == 1 and not paths.project_dir(st.CANARY_PROJECT).exists()
    sched.tick(paths)
    sched.alert_time_limit(paths)
    _assert_made_way(paths, sent)


def test_a_run_killed_during_that_stop_is_a_skip_too(paths, box, root, sent, unit):
    """The upgrade killed what did not stop, and the containers are left."""
    rec.scheduled_began(paths, ONE)
    _killed(paths)
    _upgrade_stops(paths)
    sched.tick(paths)
    assert len(box.downs) == 1
    sched.alert_time_limit(paths)
    _assert_made_way(paths, sent)


def test_the_upgrades_own_test_clears_what_is_left_and_the_skip_stays(paths, box, root, sent, unit):
    rec.scheduled_began(paths, ONE)
    _killed(paths)
    _upgrade_stops(paths)
    assert st.run_self_test(paths, trigger=rec.UPGRADE) == 0
    assert len(box.downs) == 2, "the leftover, then its own"
    sched.tick(paths)
    sched.alert_time_limit(paths)
    record = rec.load(paths)
    assert record["result"]["trigger"] == "upgrade" and "scheduled" not in record
    assert "skipped" in record and sent == []


def test_a_later_stop_is_not_taken_for_the_upgrades(paths, box, root, sent, unit, monkeypatch):
    _upgrade_stops(paths, "an-earlier-start")
    _stopped_run(paths, box, monkeypatch)
    record = rec.load(paths)
    assert record["result"]["step"] == "interrupted" and "skipped" not in record


def test_a_note_that_is_a_link_is_refused_and_logged(paths, tmp_path):
    (tmp_path / "elsewhere").write_text(ONE)
    paths.self_test_stopped.parent.mkdir(parents=True, exist_ok=True)
    paths.self_test_stopped.symlink_to(tmp_path / "elsewhere")
    assert sched.stopped_for_upgrade(paths, ONE) is False
    assert "cannot tell whether an upgrade stopped" in _log(paths)


# -- the limit on one attempt ------------------------------------------------------

def test_an_attempt_fits_in_the_time_auto_update_waits():
    locks = (Path(__file__).parents[2] / "scripts/boxmunge-upgrade.d/locks.sh").read_text()
    wait = int(re.search(r"^LOCK_WAIT_SECS=(\d+)$", locks, re.M)[1])
    assert st.STEPS_LIMIT + st.TEARDOWN_LIMIT + 30 <= wait


def test_a_scheduled_attempt_that_takes_too_long_is_stopped_and_tried_again(
        paths, box, root, sent, monkeypatch):
    def build(*_a):   # the attempt's time runs out here, however slow this machine is
        signal.setitimer(signal.ITIMER_REAL, 0.05)
        time.sleep(30)
    monkeypatch.setattr(st, "_step_build", build)
    began = time.monotonic()
    assert _scheduled(paths) == (1, [600, 600])
    assert time.monotonic() - began < 20
    assert rec.load(paths)["result"]["step"] == "time-limit" and len(sent) == 1
    assert len(box.downs) == 3 and not paths.project_dir(st.CANARY_PROJECT).exists()


def test_a_clean_up_that_takes_too_long_is_stopped(paths, box, root, sent, monkeypatch):
    monkeypatch.setattr(st, "TEARDOWN_LIMIT", 0.05)
    monkeypatch.setattr(st, "compose_down", lambda *_a, **_k: time.sleep(30))
    report = st.attempt(paths, rec.SCHEDULED)
    assert report.first_failure.name == "teardown" and "the clean-up" in report.first_failure.detail
    assert st.left_over(paths), "the health tick clears it"


# -- another run holds the run lock ------------------------------------------------

def test_a_scheduled_attempt_tries_again_after_another_run(paths, box, root, sent):
    held = rec.run_lock(paths)
    held.__enter__()
    rec.started(paths, rec.MANUAL)
    seen = []

    def sleep(_seconds):
        seen.append(rec.load(paths))
        held.__exit__(None, None, None)
    assert sched.run_scheduled(paths, sleep=sleep) == 0
    first, = seen
    assert (first["result"]["step"], first["running"]["trigger"]) == ("run-lock", "manual")
    assert rec.load(paths)["result"]["outcome"] == "passed" and sent == []


def test_a_run_lock_never_let_go_alerts_after_three_attempts(paths, box, root, sent):
    with rec.run_lock(paths):
        assert _scheduled(paths) == (1, [600, 600])
    assert len(sent) == 1 and "skipped" not in rec.load(paths)


def test_an_upgrade_goes_on_when_another_run_never_lets_go(paths, box, monkeypatch, capsys):
    monkeypatch.setattr(st, "UPGRADE_WAIT", 0)
    with rec.run_lock(paths):
        rec.started(paths, rec.MANUAL)
        assert st.run_self_test(paths, trigger=rec.UPGRADE) == 0
    assert "WARNING: the closing self-test did not run" in capsys.readouterr().err
    record = rec.load(paths)
    result = record["result"]
    assert (result["outcome"], result["step"], result["trigger"]) == (
        "could_not_run", "run-lock", "upgrade")
    assert "running" in record, "the other run's"


def test_an_upgrades_other_failures_still_fail_it(paths, box):
    box.docker_fails = "pull"
    assert st.run_self_test(paths, trigger=rec.UPGRADE) == 1


# -- what is not the self-test's ---------------------------------------------------

@pytest.mark.parametrize("kind", ["directory", "file", "link"])
def test_what_the_self_test_did_not_make_is_never_touched(paths, box, tmp_path, kind):
    foreign = paths.project_dir(st.CANARY_PROJECT)
    if kind == "file":
        foreign.write_text("mine")
    else:
        there = foreign if kind == "directory" else tmp_path / "elsewhere"
        there.mkdir()
        (there / "compose.yml").write_text("services: {}\n")
        if kind == "link":
            foreign.symlink_to(there)
    state = paths.project_health_state(st.CANARY_PROJECT)
    state.parent.mkdir(parents=True, exist_ok=True)
    state.write_text("{}")
    for remove in (lambda: st.clear_canary(paths), lambda: st._teardown_canary(foreign)):
        with pytest.raises(st.NotTheSelfTests, match="not created by the self-test"):
            remove()
    assert st.run_self_test(paths) == 1
    assert foreign.exists() and state.exists() and box.downs == []
    assert kind == "file" or (foreign / "compose.yml").exists()


def _killed_writing_its_marker(paths, monkeypatch) -> Path:
    """What the real atomic_write_text leaves when the run is killed right
    before the marker's rename: a kill unlinks nothing."""
    directory = paths.project_dir(st.CANARY_PROJECT)

    def rename(*_a, **_fds):
        raise Stopped
    with monkeypatch.context() as m:
        m.setattr("boxmunge.fileutil.os.rename", rename)
        m.setattr("boxmunge.fileutil.os.unlink", lambda *_a, **_k: None)
        with pytest.raises(Stopped):
            st._install_canary(st._canary_project_path(), directory)
    temp, = directory.iterdir()
    return temp


def test_the_marker_atomic_write_text_left_half_written_is_ours(paths, box, monkeypatch):
    temp = _killed_writing_its_marker(paths, monkeypatch)
    assert re.fullmatch(r"\.\.self-test-canary\.[0-9a-f]{12}\.tmp", temp.name)
    st._require_ours(temp.parent)


def test_a_run_killed_writing_its_marker_is_cleared(paths, box, monkeypatch):
    temp = _killed_writing_its_marker(paths, monkeypatch)
    rec.started(paths, rec.SCHEDULED)
    sched.tick(paths)
    assert not temp.parent.exists()
    _killed_writing_its_marker(paths, monkeypatch)
    assert st.run_self_test(paths) == 0


@pytest.mark.parametrize("beside", ["file", "link", "directory", "near miss"])
def test_a_marker_temp_is_not_enough_beside_anything_else(paths, box, monkeypatch, beside):
    temp = _killed_writing_its_marker(paths, monkeypatch)
    other = temp.with_name(st.CANARY_MARKER.join((".", "." + "0" * 12 + ".tmp")))
    if beside == "file":
        other = temp.with_name("notes.txt")
        other.write_text("mine")
    elif beside == "link":
        other.symlink_to(temp)
    elif beside == "directory":
        other.mkdir()
    else:
        other = temp.with_name(temp.name + ".bak")
        other.write_text("")
    with pytest.raises(st.NotTheSelfTests):
        st.clear_canary(paths)
    assert temp.exists() and other.exists()


def test_the_tick_reports_a_foreign_directory_once(paths, box):
    """A run was killed, and its directory was replaced by somebody's own."""
    rec.started(paths, rec.SCHEDULED)
    foreign = paths.project_dir(st.CANARY_PROJECT)
    foreign.mkdir()
    (foreign / "compose.yml").write_text("services: {}\n")
    for _ in range(3):
        sched.tick(paths)
    assert (foreign / "compose.yml").exists() and box.downs == []
    assert _log(paths).count("was not cleared up") == 1
    assert rec.load(paths)["result"]["step"] == "interrupted"


# -- why a backup failed -----------------------------------------------------------

def test_a_failed_backup_says_why(paths, box):
    box.backup = BackupResult(1, cause="pg_dump: " + "x" * 2000 + " password=hunter2secret refused")
    assert st.run_self_test(paths) == 1
    result = rec.load(paths)["result"]
    assert (result["outcome"], result["step"]) == ("restore_failed", "backup")
    assert result["reason"].endswith("refused") and len(result["reason"]) < 600
    assert "hunter2secret" not in result["reason"]


@pytest.mark.parametrize("cause, free", [
    ("Snapshot not stored: [Errno 28] No space left on device", 10**9), ("age failed", 10**5)])
def test_a_full_disk_could_not_run(paths, box, monkeypatch, cause, free):
    box.backup = BackupResult(1, cause=cause)
    monkeypatch.setattr(st, "_least_free", lambda _paths: (free, paths.root))
    assert st.run_self_test(paths) == 1
    result = rec.load(paths)["result"]
    assert (result["outcome"], result["step"]) == ("could_not_run", "disk-space")
    assert cause in result["reason"] and "GB free at" in result["reason"]


# -- a record that is not one ------------------------------------------------------

AT = "2026-12-01T00:00:00+00:00"


@pytest.mark.parametrize("entry", [
    {"skipped": {"at": AT}}, {"skipped": {"at": AT, "reason": 3}}, {"skipped": "yes"},
    {"scheduled": {"at": AT}}, {"scheduled": {"at": AT, "invocation": None}},
    {"running": {"at": AT}}, {"restore_failure": {"at": AT, "outcome": "restore_failed"}},
    {"alerted": {"since": AT}}, {"alerted": []}, {"settled": 3},
])
def test_a_record_with_a_missing_or_wrong_field_is_refused(paths, entry):
    from boxmunge.health_checks.self_test import check_self_test
    write_state(paths.self_test_state, entry)
    with pytest.raises(StateError, match="is not a self-test record"):
        rec.load(paths)
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n")
    check = check_self_test(paths)
    assert check.status == "warn" and "Remove the file" in check.detail
