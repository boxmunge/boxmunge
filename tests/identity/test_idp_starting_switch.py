# SPDX-License-Identifier: Apache-2.0
"""An image that answers before its start-up work is done: the switch, the journal tick
and health neither count it as failed nor as finished."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from boxmunge.health_checks import identity as check
from boxmunge.health_checks import identity_box
from boxmunge.identity import host_paths, idp_starting, image_switch, maintenance, service
from boxmunge.identity.admin_client import NoAnswer
from boxmunge.identity.backup_state import CollectError
from boxmunge.identity.journal_ship import _finish_switch, tick
from boxmunge.identity.switch_finish import finish_pending
from boxmunge.identity.switch_records import read_switches
from tests.identity import test_identity_root_check as root_check
from tests.identity.health_fakes import install
from tests.identity.test_reconcile import manifest
from tests.identity.test_switch_back import A, B, SwitchBox

LONG = 100_000


@pytest.fixture
def box(tmp_path, monkeypatch):
    return SwitchBox(tmp_path, monkeypatch)


def _starts_with_work(box, monkeypatch, seconds: int, *, on: tuple = (B,), then=lambda: None) -> None:
    """Each image in `on` has `seconds` of start-up work when compose brings it up."""
    real = box.docker.bring_up

    def bring_up(compose_file):
        real(compose_file)
        box.fake.start_up_work(monkeypatch, seconds if box.runs in on else 0)
        then()
    monkeypatch.setattr(box.docker, "bring_up", bring_up)


def _states(box) -> list[tuple]:
    return [(s["to"], s["state"]) for s in read_switches(box.store)]


# ---- the switch ------------------------------------------------------------------------------------

def test_a_switch_waits_for_the_new_images_start_up_work(box, monkeypatch):
    _starts_with_work(box, monkeypatch, 60)
    box.to(B)
    assert (box.runs, _states(box), box.alerts) == (B, [(B, "done")], [])
    assert box.fake.starting == 0


def test_a_switch_that_outwaits_the_start_up_work_is_neither_failed_nor_finished(box, monkeypatch):
    _starts_with_work(box, monkeypatch, LONG)
    box.to(B)
    assert (box.runs, _states(box), box.alerts) == (B, [(B, "pending")], [])
    assert any("still finishing its start-up work after 180 s" in line and "recorded as finished once" in line
               for line in box.lines)


def test_a_new_image_that_stops_during_its_start_up_work_is_put_back(box, monkeypatch):
    real = box.fake.exchange

    def exchange(line, timeout):
        if box.runs == B and box.fake.starting < 50:
            raise NoAnswer("connect", "internal", None, "Can't reach it.", "Look.")
        return real(line, timeout)
    monkeypatch.setattr(box.fake, "exchange", exchange)
    _starts_with_work(box, monkeypatch, 60)
    from boxmunge.identity import seccomp_record
    seccomp_record.remember(box.paths, A, {})
    with pytest.raises(image_switch.SwitchFailed, match="stopped answering during its start-up work.*runs again"):
        box.to(B)
    assert (box.runs, _states(box)) == (A, [(B, "failed")])


def test_the_running_images_start_up_work_is_waited_for_before_the_snapshots(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, 60)
    box.to(B)
    assert _states(box) == [(B, "done")] and [r["kind"] for r in box.snapshots()] == ["pre-upgrade"]


def test_an_upgrade_stops_with_nothing_switched_while_the_running_image_is_starting(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, LONG)
    with pytest.raises(service.ServiceError, match="nothing was switched.*upgrade --apply"):
        box.to(B)
    assert (box.runs, _states(box), box.snapshots()) == (A, [], [])


def test_an_upgrade_waits_for_a_realm_that_is_starting_by_itself(box, monkeypatch):
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")

    def sleep(s):
        slept.append(s)
        if len(slept) == 100:
            box.fake.set_state("shop", "ready")
    monkeypatch.setattr(idp_starting, "sleep", sleep)
    box.to(B)
    assert (box.runs, _states(box), len(slept)) == (B, [(B, "done")], 100)


def test_an_upgrade_stops_with_nothing_switched_when_the_realm_stays_so(box, monkeypatch):
    box.deploy("forum", manifest("forum"))
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    with pytest.raises(CollectError, match="realm shop's data.*nothing was switched.*upgrade --apply"):
        box.to(B)
    assert (box.runs, _states(box), len(slept)) == (A, [], idp_starting.START_UP_WAIT)
    assert box.snapshots("shop") == box.snapshots("forum") == []


def test_going_back_gives_the_realm_a_moment_and_then_goes_on(box, monkeypatch):
    box.to(B)
    slept = box.fake.start_up_work(monkeypatch, 0)
    box.fake.set_state("shop", "starting")
    box.to(A)
    assert (box.runs, _states(box)[-1]) == (A, (A, "done"))
    assert len(slept) <= 2 * idp_starting.REALM_WAIT
    assert "can't check realm shop's data" in box.alerts[0][1]


def test_going_back_does_not_depend_on_the_image_it_leaves_being_done(box, monkeypatch):
    _starts_with_work(box, monkeypatch, LONG)
    box.to(B)
    box.to(A)
    assert (box.runs, _states(box)[-1]) == (A, (A, "done"))
    assert "still finishing its start-up work" in box.alerts[0][1]


def test_a_starting_realm_is_reported_without_an_alert():
    lines, alerts = image_switch.realm_lines({"version": "0.1.0", "realms": [{"realm": "shop", "state": "starting"}],
                                              "warnings": [{"code": "admin_starting", "message": "Not finished."}]})
    assert alerts == [] and "still finishing its start-up work" in lines[0]


# ---- the journal tick --------------------------------------------------------------------------------

@pytest.fixture
def pending(box, monkeypatch):
    _starts_with_work(box, monkeypatch, LONG)
    box.to(B)
    return box


def test_the_tick_finishes_the_switch_once_the_work_is_done(pending):
    assert finish_pending(pending.backups(), pending.docker) == [] and _states(pending) == [(B, "pending")]
    pending.fake.starting = 0
    lines = finish_pending(pending.backups(), pending.docker)
    assert _states(pending) == [(B, "done")] and "Realm shop: serving" in lines[1]
    assert finish_pending(pending.backups(), pending.docker) == []


def test_finishing_a_switch_alerts_for_a_realm_that_came_out_paused(pending):
    pending.fake.starting = 0
    pending.fake.set_state("shop", "store_not_migrated")
    finish_pending(pending.backups(), pending.docker)
    assert "data upgrade failed at start-up" in pending.alerts[0][1]


def test_a_switch_is_not_finished_under_a_restore_or_for_another_image(pending):
    pending.fake.starting = 0
    with maintenance.held(pending.paths):
        assert finish_pending(pending.backups(), pending.docker) == []
    pending.docker.image = "ghcr.io/boxmunge/niobiumm@" + A
    assert finish_pending(pending.backups(), pending.docker) == []
    assert _states(pending) == [(B, "pending")]


def test_a_switch_that_cannot_be_finished_is_a_problem_of_the_run(pending, monkeypatch):
    pending.fake.starting = 0
    monkeypatch.setattr(service, "Docker", lambda: pending.docker)

    def down(line, timeout):
        raise NoAnswer("connect", "internal", None, "Can't reach it.", "Look.")
    monkeypatch.setattr(pending.fake, "exchange", down)
    [problem] = _finish_switch(pending.backups())
    assert "could not be recorded as finished" in problem


def test_a_tick_leaves_snapshots_and_the_export_to_the_next_run(box, monkeypatch):
    box.fake.start_up_work(monkeypatch, LONG)
    state, lines = tick(box.backups())
    assert state["failures"] == [] and any("still finishing its start-up work" in line for line in lines)
    assert box.snapshots() == [] and state["last_export_at"] is None
    box.fake.starting = 0
    state, _ = tick(box.backups())
    assert len(box.snapshots()) == 1 and state["last_export_at"] is not None


# ---- health ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("minutes, status, words", [
    (9, "ok", "is finishing its start-up work"),
    (11, "warn", "has been at its start-up work for 11 minutes"),
])
def test_health_notes_the_start_up_work_and_warns_when_it_takes_long(tmp_path, monkeypatch, minutes, status, words):
    install(monkeypatch, check, "2026-12-20T09:58:00Z")
    paths, fake = root_check.make_box(tmp_path)
    fake.starting = 1
    monkeypatch.setattr(check, "_admin_started", lambda: root_check.NOW - timedelta(minutes=minutes))
    got = root_check.run(paths, fake)
    assert (got.status, got.detail.count("its start-up work")) == (status, 1)
    assert words in got.detail and "starting" in got.detail
    assert ("It says: The start-up work isn't finished." in got.detail) == (status == "warn")   # its own reason
    assert "Sign-in goes on for realms whose data is already up to date" in got.detail and "paused" not in got.detail
    assert ("may not take effect until then" in got.detail) == (status == "warn")


def test_the_services_reason_is_one_clean_short_line():
    found = identity_box.Findings()
    message = "store \x1b[31mbad\x1b[0m\nsecond line " + "x" * 5000
    identity_box.starting_findings(root_check.NOW - timedelta(minutes=11), root_check.NOW,
                                   [{"code": "admin_starting", "message": message}], found)
    text = str(vars(found))
    assert "It says: store bad second line xxx" in text and "\\x1b" not in text and "\\n" not in text
    assert "x" * 300 not in text


def test_a_container_start_is_read_with_dockers_nanoseconds():
    docker = SimpleNamespace(run=lambda *a, timeout: SimpleNamespace(
        returncode=0, stdout="2026-12-20T09:58:00.123456789Z\n", stderr=""))
    started = identity_box.container_started(docker, host_paths.CONTAINERS[1])
    assert root_check.NOW - started < timedelta(minutes=2)
