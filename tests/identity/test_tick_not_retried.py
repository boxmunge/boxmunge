# SPDX-License-Identifier: Apache-2.0
"""A journal run clears a recorded failure only by doing the same work again: what it leaves to a
later run stays on record, and `upgrade --apply` says so. The real tick, on the fake service."""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

from boxmunge.health_checks.identity_findings import Findings
from boxmunge.health_checks.identity_journal import shipping_findings
from boxmunge.identity import apply_recheck, journal_ship
from boxmunge.identity.backup_state import STATE, CollectError, empty_state
from boxmunge.identity.idp_starting import StillStarting
from boxmunge.identity.journal_ship import EXPORT_EVERY, read_state, record_failure, tick
from boxmunge.identity.service import JOURNAL_UNIT
from tests.identity.backup_box import IdentityBox
from tests.identity.test_reconcile import manifest

DISK = ("internal", None, "disk I/O error", "Check the disk.")


@pytest.fixture
def box(tmp_path, monkeypatch):
    box = IdentityBox(tmp_path, monkeypatch)
    for realm in ("shop", "forum"):
        box.deploy(realm, manifest(realm))
    assert tick(box.backups())[0]["failures"] == []
    return box


def run(box) -> list[tuple]:
    """One tick; its failures as (realm, the start of the message, whether it was tried in this run)."""
    state, _ = tick(box.backups())
    return [(f["realm"], f["message"].split(":")[0], not f.get("not_retried")) for f in state["failures"]]


def failed_export(box) -> None:
    box.later(hours=25)
    box.fake.refuse_next["journal.export"] = DISK
    assert run(box) == [(None, "journal.export failed", True)]


def failed_snapshot(box, realm: str) -> None:
    box.later(hours=25)

    def snapshot(name, kind, backups=(b := box.backups()), real=b.snapshot):
        if name == realm:
            raise CollectError("disk I/O error")
        return real(name, kind)
    b.snapshot = snapshot
    assert [f["realm"] for f in tick(b)[0]["failures"]] == [realm]


SNAPSHOT, EXPORT = "The daily snapshot failed", "journal.export failed"


def test_a_failed_export_stands_while_the_service_starts_and_is_tried_as_soon_as_it_can_be(box):
    failed_export(box)
    box.fake.starting = 60
    assert run(box) == run(box) == [(None, EXPORT, False)]
    box.fake.starting = 0
    before = read_state(box.store)["last_export_at"]
    assert run(box) == [] and read_state(box.store)["last_export_at"] != before


def test_a_failed_export_is_tried_again_though_nothing_is_new_since(box):
    with box.store.lock(0, "the test"):     # as after an export that failed though its snapshots were taken
        box.store.write_json(STATE, {**box.store.read_json(STATE, empty_state()),
                                     "failures": [{"realm": None, "message": f"{EXPORT}: disk I/O error"}]})
    box.later(minutes=5)
    before = read_state(box.store)["last_export_at"]
    assert run(box) == [] and read_state(box.store)["last_export_at"] != before


def test_one_realms_failed_snapshot_stands_while_that_realm_starts(box):
    failed_snapshot(box, "shop")
    box.fake.set_state("shop", "starting")
    assert run(box) == [("shop", SNAPSHOT, False)]
    box.fake.set_state("shop", "ready")
    assert run(box) == []


def test_another_realms_success_clears_only_its_own_failure(box):
    box.later(hours=25)
    b = box.backups()
    b.snapshot = lambda realm, kind: (_ for _ in ()).throw(CollectError("disk I/O error"))
    assert {f["realm"] for f in tick(b)[0]["failures"]} == {"shop", "forum"}
    box.fake.set_state("shop", "starting")
    assert run(box) == [("shop", SNAPSHOT, False)]


def test_a_realm_past_the_runs_budget_keeps_its_failure(box, monkeypatch):
    failed_snapshot(box, "shop")
    monkeypatch.setattr(journal_ship, "SNAPSHOT_BUDGET", journal_ship.SNAPSHOT_BUDGET * 0)
    assert run(box) == [("shop", SNAPSHOT, False)]


def test_a_service_that_does_not_answer_leaves_every_earlier_failure(box):
    failed_export(box)
    box.fake.refuse_next["health"] = DISK
    assert run(box) == [(None, "The identity backup run stopped", True), (None, EXPORT, False)]
    box.fake.starting = 60
    assert run(box) == [(None, "The identity backup run stopped", False), (None, EXPORT, False)]
    box.fake.starting = 0
    assert run(box) == []


def test_a_realm_that_is_gone_does_not_keep_its_failure(box):
    failed_snapshot(box, "shop")
    del box.fake.realms["shop"]
    run(box)
    assert run(box) == []


def test_a_configuration_that_could_not_be_read_is_forgotten_once_a_run_starts_and_hides_nothing(box):
    failed_export(box)
    problem = "The identity backups didn't run: boxmunge.yml can't be read (x)."
    record_failure(box.store, problem)
    record_failure(box.store, problem)
    assert [(f["message"].split(":")[0], f.get("not_retried")) for f in read_state(box.store)["failures"]] == [
        ("The identity backups didn't run", None), (EXPORT, True)]
    box.fake.starting = 60
    assert run(box) == [(None, EXPORT, False)]


def test_a_copy_error_the_run_did_not_look_at_again_is_marked(box):
    error = {"realm": "shop", "seq": 3, "message": "The copy is broken."}
    with box.store.lock(0, "the test"):
        box.store.write_json(STATE, {**box.store.read_json(STATE, empty_state()), "errors": [error]})
    box.fake.starting = 60
    assert tick(box.backups())[0]["errors"] == [{**error, "not_retried": True}]


@pytest.mark.parametrize("fail", [failed_export, lambda box: failed_snapshot(box, "shop")])
@pytest.mark.parametrize("alone", [False, True])
def test_the_apply_does_not_call_work_that_was_not_done_a_pass(box, monkeypatch, capsys, fail, alone):
    fail(box)
    before = apply_recheck.journal_failure(box.paths).text
    if alone:
        box.fake.set_state("shop", "starting")
        box.fake.set_state("forum", "starting")
        box.fake.refuse_next["journal.export"] = DISK
    else:
        box.fake.starting = 600

    def systemctl(*args, timeout=30):
        if args[0] == "start":
            assert args[1] == JOURNAL_UNIT
            tick(box.backups())
        return SimpleNamespace(returncode=0, stdout="inactive")

    def still(*a, **kw):
        raise StillStarting("health", 180)

    monkeypatch.setattr(apply_recheck, "_systemctl", systemctl)
    monkeypatch.setattr(apply_recheck, "wait_until_started", still)
    apply_recheck.repeat_failed(box.paths)
    out = capsys.readouterr().out
    assert "passes now" not in out and apply_recheck.journal_failure(box.paths) is not None
    if not alone:
        assert f"journal run was not retried, so its failure stays on record: {before}" in out


def test_the_apply_says_a_run_that_was_skipped_retried_nothing(box, monkeypatch, capsys):
    failed_export(box)

    def systemctl(*args, timeout=30):
        if args[0] == "start":
            with box.store.lock(0, "a restore"):
                tick(box.backups())
        return SimpleNamespace(returncode=0, stdout="inactive")

    monkeypatch.setattr(apply_recheck, "_systemctl", systemctl)
    monkeypatch.setattr(apply_recheck, "wait_until_started", lambda *a, **kw: None)
    apply_recheck.repeat_failed(box.paths)
    assert "journal run was not retried" in capsys.readouterr().out


# ---- health ------------------------------------------------------------------------------------------

def health(box) -> list[tuple[str, str]]:
    found = Findings()
    shipping_findings(read_state(box.store), {}, box.fake.clock, found)
    return found.items


@pytest.mark.parametrize("fail", [failed_export, lambda box: failed_snapshot(box, "shop")])
def test_health_warns_of_a_failure_until_a_retry_fails_too(box, monkeypatch, fail):
    monkeypatch.setattr("boxmunge.health_checks.identity_journal.DEAD_AFTER", EXPORT_EVERY * 9)
    fail(box)
    [(status, text)] = health(box)
    assert status == "error" and "not retried" not in text
    box.fake.starting = 60
    for _ in range(3):
        run(box)
        [(status, text)] = health(box)
        assert status == "warn" and "disk I/O error" in text and "It was not retried yet" in text
        assert text.count("Fix: ") == 1
    box.fake.starting = 0
    fail(box)
    assert [s for s, _ in health(box)] == ["error"]
    run(box)
    assert health(box) == []


def test_unnamed_journals_stay_an_error_on_a_run_that_did_not_export(box):
    message = "The journals of 1 realm can't be named. Fix: do this."
    with box.store.lock(0, "the test"):
        box.store.write_json(STATE, {**box.store.read_json(STATE, empty_state()),
                                     "unnamed": {"realm_ids": ["rlm_x"], "message": message}})
    state, _ = tick(box.backups())
    assert state["failures"] == [{"realm": None, "message": message, "not_retried": True}]
    assert [s for s, _ in health(box)] == ["error"]
    box.later(hours=25)
    assert tick(box.backups())[0]["failures"] == []


# ---- the job's exit code ------------------------------------------------------------------------------

@pytest.fixture
def job(box, monkeypatch):
    """main() on this box, as root (its own check only: the files are the test user's)."""
    real = os.geteuid
    monkeypatch.setattr("os.geteuid", lambda: 0 if sys._getframe(1).f_code is journal_ship.main.__code__ else real())
    monkeypatch.setattr("boxmunge.paths.BoxPaths", lambda: box.paths)
    monkeypatch.setattr("boxmunge.identity.offbox.from_config", lambda paths: box.offbox)
    monkeypatch.setattr("boxmunge.commands.identity_ensure.admin_client", lambda actor: None)
    monkeypatch.setattr("boxmunge.identity.backup_store.AgeCipher", lambda paths: None)
    monkeypatch.setattr(journal_ship, "Backups", lambda *a, **kw: box.backups())
    monkeypatch.setattr(journal_ship, "_finish_switch", lambda backups: [])
    return journal_ship.main


def test_the_job_fails_only_for_what_it_tried(box, job, capsys):
    box.later(hours=25)
    box.fake.refuse_next["journal.export"] = DISK
    assert job() == 1 and "ERROR: journal.export failed" in capsys.readouterr().err
    box.fake.starting = 60
    assert job() == 0
    err = capsys.readouterr().err
    assert "WARNING: Not retried in this run, so still on record: journal.export failed" in err and "ERROR" not in err
    box.fake.refuse_next["health"] = DISK
    assert job() == 1       # a real failure beside one that was not retried
    box.fake.starting = 0
    assert job() == 0 and read_state(box.store)["failures"] == []
