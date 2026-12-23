# SPDX-License-Identifier: Apache-2.0
"""How a self-test run is judged, stored, locked, scheduled and tidied up.
The steps' own commands are faked; nothing here needs Docker."""
from __future__ import annotations

import socket
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from boxmunge import self_test_alerts, self_test_schedule as sched
from boxmunge import self_test_record as rec
from boxmunge.commands import backup_cmd, restore
from boxmunge.commands import self_test_cmd as st
from boxmunge.docker_run import DockerError
from boxmunge.state import StateError, read_state, write_state
from boxmunge.upgrade_state import UpgradeInProgress, UpgradeStateError

REAL_PREFLIGHT = st._step_preflight


class Box:
    """The world a run sees: every part works until a test breaks one."""

    def __init__(self) -> None:
        self.docker_fails = self.down_fails = None   # words of the command that fails
        self.healthy = [True, True]                  # at the start, after the restore
        self.backup = self.restore = 0
        self.rows = [3, 0, 3]                        # inserted, wiped, restored
        self.commands, self.downs = [], []


@pytest.fixture
def box(paths, monkeypatch):
    box = Box()

    def docker(cmd, **kwargs):
        box.commands.append((cmd, kwargs))
        if box.docker_fails and box.docker_fails in cmd:
            raise DockerError(f"{box.docker_fails} failed: registry said no")

    def down(*args, **kwargs):
        box.downs.append(args)
        if box.down_fails:
            raise DockerError(box.down_fails)
    monkeypatch.setattr(st, "docker_run", docker)
    monkeypatch.setattr(st, "compose_down", down)
    monkeypatch.setattr(st, "_step_preflight", lambda *_a: True)
    monkeypatch.setattr(st, "_wait_for_health", lambda *_a, **_k: box.healthy.pop(0))
    monkeypatch.setattr(st, "_http_post", lambda *_a, **_k: {})
    monkeypatch.setattr(st, "_http_get_json", lambda *_a, **_k: {"count": box.rows.pop(0)})
    monkeypatch.setattr(st.subprocess, "run", lambda *_a, **_k: None)
    monkeypatch.setattr(backup_cmd, "run_backup", lambda *_a, **_k: box.backup)
    monkeypatch.setattr(restore, "run_restore", lambda *_a, **_k: box.restore)
    return box


@pytest.fixture
def sent(monkeypatch):
    sent = []

    def notify(_paths, title, body, **kwargs):
        sent.append((title, body, kwargs))
        return True
    monkeypatch.setattr(self_test_alerts, "notify", notify)
    return sent


@pytest.fixture
def root(paths, monkeypatch, sent):
    @contextmanager
    def lock(_paths):
        yield
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n")
    monkeypatch.setattr(sched, "running_as_root", lambda: True)
    monkeypatch.setattr(sched, "upgrade_lock", lock)
    monkeypatch.setattr(sched, "migration_in_progress", lambda _paths: None)
    monkeypatch.setattr(sched, "SCHEDULED_SHUTDOWN", paths.state / "no-shutdown")


def _scheduled(paths) -> tuple[int, list]:
    slept = []
    return sched.run_scheduled(paths, sleep=slept.append), slept


# -- outcomes ----------------------------------------------------------------------

@pytest.mark.parametrize("broken, outcome, step", [
    ({}, "passed", ""),
    ({"docker_fails": "pull"}, "could_not_run", "build"),
    ({"docker_fails": "build"}, "could_not_run", "build"),
    ({"docker_fails": "up"}, "could_not_run", "start"),
    ({"healthy": [False]}, "could_not_run", "start"),
    ({"rows": [1]}, "could_not_run", "insert-data"),
    ({"backup": 1}, "restore_failed", "backup"),
    ({"rows": [3, 2]}, "could_not_run", "wipe"),
    ({"restore": 1}, "restore_failed", "restore"),
    ({"healthy": [True, False]}, "restore_failed", "restore"),
    ({"rows": [3, 0, 2]}, "restore_failed", "restore"),
    # A teardown that fails after a failed restore does not change the verdict.
    ({"restore": 1, "down_fails": "busy"}, "restore_failed", "restore"),
])
def test_the_step_that_failed_decides_the_outcome(paths, box, sent, broken, outcome, step):
    for name, value in broken.items():
        setattr(box, name, value)
    assert st.run_self_test(paths) == (0 if outcome == "passed" else 1)
    record = rec.load(paths)
    assert (record["result"]["outcome"], record["result"]["step"]) == (outcome, step)
    assert record["result"]["trigger"] == "manual"
    assert ("last_pass" in record) == (outcome == "passed")
    assert "running" not in record
    assert sent == [], "a run somebody started tells them itself"


def test_the_reason_keeps_what_docker_said(paths, box):
    box.docker_fails = "pull"
    st.run_self_test(paths)
    assert "registry said no" in rec.load(paths)["result"]["reason"]


def test_the_images_have_a_limit_of_their_own(paths, box, sent):
    st.run_self_test(paths)
    (pull, pull_kw), (build, build_kw), (up, up_kw) = box.commands
    assert "pull" in pull and "build" in build
    assert 120 < build_kw["timeout"] <= pull_kw["timeout"] <= st.BUILD_TIMEOUT
    assert up_kw["timeout"] == st.START_TIMEOUT
    assert up[-3:] == ["--no-build", "--pull", "never"]


@pytest.mark.parametrize("case, says", [
    ("ready", None), ("signer", "cannot sign: no key"), ("disk", "GB free"), ("port", "not usable")])
def test_preflight(paths, monkeypatch, case, says):
    def check(_paths):
        if case == "signer":
            raise st.signer_client.SignerError("no key", "make one")
    monkeypatch.setattr(st.signer_client, "check", check)
    monkeypatch.setattr(st.shutil, "disk_usage",
                        lambda _p: SimpleNamespace(free=10**8 if case == "disk" else 10**12))
    report = st.SelfTestReport()
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        port = taken.getsockname()[1]
        if case != "port":
            taken.close()
        monkeypatch.setattr(st, "CANARY_PORT", port)
        assert REAL_PREFLIGHT(report, paths, rec.MANUAL) is (says is None)
        if case == "disk":
            assert REAL_PREFLIGHT(st.SelfTestReport(), paths, rec.UPGRADE) is True
    if says:
        assert says in report.first_failure.detail
        assert report.outcome == "could_not_run"


def test_a_copy_that_fails_could_not_run(paths, box, monkeypatch):
    def full(*_a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(st, "copy_entry_nofollow", full)
    assert st.run_self_test(paths) == 1
    result = rec.load(paths)["result"]
    assert (result["outcome"], result["step"]) == ("could_not_run", "setup")
    assert not paths.project_dir(st.CANARY_PROJECT).exists()


# -- the record --------------------------------------------------------------------

def test_results_keep_the_last_pass_and_unknown_keys(paths):
    assert rec.load(paths) == {}
    write_state(paths.self_test_state, {"from_a_later_release": [1]})
    rec.finished(paths, rec.PASSED, "", "", rec.MANUAL)
    passed = rec.load(paths)["last_pass"]
    for count in (1, 2):
        rec.finished(paths, rec.COULD_NOT_RUN, "build", "no", rec.SCHEDULED)
        assert rec.load(paths)["not_run_count"] == count
    rec.finished(paths, rec.RESTORE_FAILED, "restore", "bad", rec.SCHEDULED)
    rec.finished(paths, rec.COULD_NOT_RUN, "build", "no", rec.SCHEDULED)
    record = rec.load(paths)
    assert record["restore_failure"]["reason"] == "bad"
    assert record["last_pass"] == passed and record["from_a_later_release"] == [1]
    rec.finished(paths, rec.PASSED, "", "", rec.MANUAL)
    assert "restore_failure" not in rec.load(paths)


@pytest.mark.parametrize("text", ["", "{", "[]", '{"last_pass": 3}', '{"result": {}}',
                                  '{"alerted": {"since": "2026-12-01T00:00:00"}}'])
def test_a_corrupt_record_is_reported_and_left_as_it_is(paths, box, capsys, text):
    paths.self_test_state.parent.mkdir(parents=True, exist_ok=True)
    paths.self_test_state.write_text(text)
    with pytest.raises(StateError):
        rec.load(paths)
    assert st.run_self_test(paths) == 0, "the run itself passed"
    assert str(paths.self_test_state) in capsys.readouterr().err
    assert paths.self_test_state.read_text() == text


# -- one run at a time -------------------------------------------------------------

def test_a_second_run_says_one_is_running_and_records_nothing(paths, box, capsys):
    with rec.run_lock(paths):
        assert st.run_self_test(paths) == 1
    assert "already running" in capsys.readouterr().err
    assert box.commands == [] and rec.load(paths) == {}


def test_an_upgrade_waits_for_a_running_test(paths, box, monkeypatch):
    waits = []

    @contextmanager
    def lock(_paths, *, wait):
        waits.append(wait)
        yield
    monkeypatch.setattr(rec, "run_lock", lock)
    st.run_self_test(paths)
    box.healthy, box.rows = [True, True], [3, 0, 3]
    assert st.run_self_test(paths, trigger=rec.UPGRADE) == 0
    assert waits == [0, st.UPGRADE_WAIT]
    assert rec.load(paths)["result"]["trigger"] == "upgrade"


# -- an interrupted run ------------------------------------------------------------

class Stopped(BaseException):
    pass


def test_a_stopped_run_tidies_up_and_says_it_was_stopped(paths, box, monkeypatch):
    def stopped(*_a):
        raise Stopped
    monkeypatch.setattr(st, "_step_backup", stopped)
    with pytest.raises(Stopped):
        st.run_self_test(paths)
    assert len(box.downs) == 1 and not paths.project_dir(st.CANARY_PROJECT).exists()
    result = rec.load(paths)["result"]
    assert (result["outcome"], result["step"]) == ("could_not_run", "interrupted")


def _killed(paths) -> None:
    """What a run leaves when it is killed outright."""
    rec.started(paths, rec.SCHEDULED)
    st._install_canary(st._canary_project_path(), paths.project_dir(st.CANARY_PROJECT))


def test_the_tick_clears_a_dead_run_and_records_it(paths, box):
    _killed(paths)
    other = paths.project_dir("other")
    other.mkdir()
    sched.tick(paths)
    assert box.downs == [(paths.project_dir(st.CANARY_PROJECT),)]
    assert not paths.project_dir(st.CANARY_PROJECT).exists() and other.exists()
    result = rec.load(paths)["result"]
    assert (result["step"], result["trigger"]) == ("interrupted", "scheduled")
    sched.tick(paths)
    assert len(box.downs) == 1 and rec.load(paths)["not_run_count"] == 1


def test_the_tick_leaves_a_live_run_alone(paths, box):
    _killed(paths)
    with rec.run_lock(paths):
        sched.tick(paths)
    assert box.downs == [] and st.left_over(paths)
    assert "running" in rec.load(paths)


def test_the_tick_leaves_a_foreign_directory_alone(paths, box):
    foreign = paths.project_dir(st.CANARY_PROJECT)
    foreign.mkdir()
    (foreign / "data.txt").write_text("mine")
    sched.tick(paths)
    assert (foreign / "data.txt").exists() and box.downs == []


def test_the_tick_dates_a_new_box_once(paths):
    sched.tick(paths)
    first = rec.load(paths)["first_at"]
    write_state(paths.self_test_state, {"first_at": "2026-12-01T00:00:00+00:00"})
    sched.tick(paths)
    assert first and rec.load(paths) == {"first_at": "2026-12-01T00:00:00+00:00"}


def test_a_teardown_stopped_half_way_can_be_finished(paths, box):
    """compose.yml goes right after the containers; the marker goes last."""
    _killed(paths)
    project_dir = paths.project_dir(st.CANARY_PROJECT)
    (project_dir / "compose.yml").unlink()
    st.clear_canary(paths)
    assert box.downs == [] and not project_dir.exists()


# -- the weekly run ----------------------------------------------------------------

def test_a_pass_needs_one_attempt_and_no_alert(paths, box, root, sent):
    assert _scheduled(paths) == (0, [])
    assert rec.load(paths)["result"]["trigger"] == "scheduled" and sent == []


def test_a_failed_restore_alerts_at_once(paths, box, root, sent):
    box.restore = 1
    assert _scheduled(paths) == (1, [])
    (title, body, kwargs), = sent
    assert title == "Self-test failed: backup or restore" and "Step restore" in body
    assert kwargs["component"] == "self-test"


def test_could_not_run_is_tried_three_times_then_alerts(paths, box, root, sent):
    box.docker_fails = "pull"
    assert _scheduled(paths) == (1, [600, 600])
    assert [title for title, *_ in sent] == ["Self-test could not run"]
    assert rec.load(paths)["not_run_count"] == 3


def test_a_retry_that_passes_is_quiet(paths, box, root, sent, monkeypatch):
    box.docker_fails = "pull"

    def sleep(_seconds):
        box.docker_fails = None
    assert sched.run_scheduled(paths, sleep=sleep) == 0
    assert sent == [] and rec.load(paths)["not_run_count"] == 0


def test_a_repeat_says_still_and_a_pass_sends_one_notice(paths, box, root, sent):
    for _ in range(2):
        box.restore, box.healthy, box.rows = 1, [True, True], [3, 0, 3]
        _scheduled(paths)
    since = rec.load(paths)["alerted"]["since"][:10]
    assert sent[1][0] == "Self-test still failing: backup or restore"
    assert f"since {since}" in sent[1][1]
    for _ in range(2):
        box.restore, box.healthy, box.rows = 0, [True, True], [3, 0, 3]
        assert st.run_self_test(paths) == 0
    assert [title for title, *_ in sent[2:]] == ["Self-test passes again"]


def test_an_alert_no_channel_took_is_not_counted(paths, box, root, monkeypatch):
    monkeypatch.setattr(self_test_alerts, "notify", lambda *_a, **_k: False)
    box.restore = 1
    _scheduled(paths)
    assert "alerted" not in rec.load(paths)


def test_a_failure_alerts_with_a_corrupt_record(paths, box, root, sent):
    paths.self_test_state.parent.mkdir(parents=True, exist_ok=True)
    paths.self_test_state.write_text("{")
    box.restore = 1
    assert _scheduled(paths)[0] == 1
    assert len(sent) == 1


def _raising(error):
    def lock(_paths):
        raise error
    return lock


def _shutdown(paths, text):
    paths.state.mkdir(parents=True, exist_ok=True)
    (paths.state / "no-shutdown").write_text(text)


def _in(minutes: int) -> str:
    at = datetime.now(timezone.utc) + timedelta(minutes=minutes)
    return f"USEC={int(at.timestamp() * 1e6)}\nWARN_WALL=1\nMODE=reboot\n"


@pytest.mark.parametrize("why", ["upgrade", "probation", "migration", "reboot", "odd", "other"])
def test_a_skip_is_recorded_and_quiet(paths, box, root, sent, monkeypatch, why):
    says = {"upgrade": "in progress", "probation": "in probation", "migration": "migration",
            "reboot": "is due at", "odd": "does not say when", "other": "another self-test"}[why]
    if why == "upgrade":
        monkeypatch.setattr(sched, "upgrade_lock", _raising(UpgradeInProgress("an upgrade is in progress")))
    elif why == "probation":
        paths.probation.parent.mkdir(parents=True, exist_ok=True)
        paths.probation.write_text("{}")
    elif why == "migration":
        monkeypatch.setattr(sched, "migration_in_progress", lambda _paths: {})
    elif why in ("reboot", "odd"):
        _shutdown(paths, _in(60) if why == "reboot" else "MODE=reboot\n")
    if why == "other":
        with rec.run_lock(paths):
            assert _scheduled(paths) == (0, [])
    else:
        assert _scheduled(paths) == (0, [])
    record = rec.load(paths)
    assert says in record["skipped"]["reason"]
    assert "result" not in record and box.commands == [] and sent == []


def test_a_reboot_later_in_the_day_does_not_skip(paths, box, root):
    _shutdown(paths, _in(14 * 60))
    assert _scheduled(paths)[0] == 0
    assert "skipped" not in rec.load(paths)


def test_a_shutdown_record_that_is_a_link_is_refused(paths, monkeypatch, tmp_path):
    link = tmp_path / "scheduled"
    link.symlink_to(tmp_path / "elsewhere")
    monkeypatch.setattr(sched, "SCHEDULED_SHUTDOWN", link)
    with pytest.raises(OSError):
        sched._shutdown_due(rec.now_utc())


def test_an_unusable_upgrade_lock_could_not_run(paths, box, root, sent, monkeypatch):
    monkeypatch.setattr(sched, "upgrade_lock", _raising(UpgradeStateError("not root's")))
    assert _scheduled(paths) == (1, [600, 600])
    assert rec.load(paths)["result"]["step"] == "upgrade-lock" and len(sent) == 1


def test_every_attempt_holds_the_upgrade_lock_and_no_wait_does(paths, box, root, monkeypatch):
    held = []

    @contextmanager
    def lock(_paths):
        held.append("taken")
        yield
        held.append("released")
    monkeypatch.setattr(sched, "upgrade_lock", lock)
    box.docker_fails = "pull"
    sched.run_scheduled(paths, sleep=lambda _s: held.append("wait"))
    assert held == ["taken", "released", "wait"] * 2 + ["taken", "released"]


def test_switched_off_does_nothing(paths, box, root, capsys):
    paths.config_file.write_text("hostname: box.example.com\nself_test: {weekly: false}\n")
    assert _scheduled(paths) == (0, [])
    assert box.commands == [] and not paths.self_test_state.exists()


def test_a_config_that_cannot_be_read_fails_the_run(paths, box, root, capsys):
    paths.config_file.write_text("hostname: box.example.com\nself_test: {weekly: perhaps}\n")
    assert _scheduled(paths)[0] == 1
    assert "self_test" in capsys.readouterr().err and box.commands == []


def test_the_scheduled_run_is_roots(paths, box, monkeypatch, capsys):
    monkeypatch.setattr(sched, "running_as_root", lambda: False)
    assert _scheduled(paths)[0] == 1
    assert "Run `boxmunge self-test` instead" in capsys.readouterr().err
    assert read_state(paths.self_test_state) == {}


# -- a run stopped on the way ------------------------------------------------------

@pytest.fixture
def unit(monkeypatch):
    """What systemd says of the service; the run's own invocation is "one"."""
    monkeypatch.setenv("INVOCATION_ID", "one")
    unit = {"ActiveState": "failed", "InvocationID": "one", "Result": "timeout"}

    def show(cmd, **_kwargs):
        assert cmd[:3] == ["systemctl", "show", "boxmunge-self-test.service"]
        return SimpleNamespace(returncode=0, stderr="",
                               stdout="".join(f"{k}={v}\n" for k, v in unit.items()))
    monkeypatch.setattr(sched, "subprocess", SimpleNamespace(run=show))
    return unit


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
        _shutdown(paths, _in(60))
    _scheduled(paths)
    assert "scheduled" not in rec.load(paths)
    alerts = len(sent)
    sched.alert_time_limit(paths)
    assert len(sent) == alerts == int(end == "fail")
