# SPDX-License-Identifier: Apache-2.0
"""Going back on the latest identity image switch: it completes on the older image even
when the fresh snapshots can't be taken, and any other switch still stops there."""
from __future__ import annotations

from datetime import timedelta
from functools import partial
from types import SimpleNamespace

import pytest

from boxmunge import platform_services
from boxmunge.backup import BackupError
from boxmunge.identity import host_paths, image_switch, service, switch_back
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup import (
    PRE_UPGRADE_GRACE, STATE, SWITCHES, CollectError, empty_state, finish_switch, pins_covered, read_switches,
    record_switch, superseded_pins)
from boxmunge.identity.image_check import Verified
from boxmunge.identity.journal_ship import tick
from boxmunge.identity.offbox import OffboxError
from boxmunge.identity.root_dir import RootDirError
from tests.identity.backup_box import IdentityBox
from tests.identity.test_identity_restore import Run
from tests.identity.test_reconcile import manifest
from tests.identity.test_service import FakeDocker

A, B, C = (f"sha256:{c * 64}" for c in "abc")
IMAGE = "ghcr.io/boxmunge/niobiumm@"
STOPPED = "The boxmunge-system container is exited, not running."


class Containers(FakeDocker):
    """Runs whatever image compose brought up last; one in `broken` doesn't start."""
    broken: tuple = ()

    def bring_up(self, compose_file):
        super().bring_up(compose_file)
        runs = next(d for d in (A, B, C) if d in compose_file.read_text())
        if runs in self.broken:
            raise service.ServiceError("boxmunge-idp-admin is unhealthy")
        self.image = IMAGE + runs


class SwitchBox(IdentityBox):
    """Realm shop, on a box whose identity service was started on A."""

    def __init__(self, tmp_path, monkeypatch):
        super().__init__(tmp_path, monkeypatch)
        self.deploy("shop", manifest("shop"))
        self.docker, self.lines, self.alerts, self.logged = Containers(image=None), [], [], []
        self.monkeypatch = monkeypatch
        monkeypatch.setattr(service, "box_pin", lambda: None)
        monkeypatch.setattr(service, "_release", lambda: "0.14.0")
        monkeypatch.setattr(image_switch, "switch", partial(image_switch.switch, now=lambda: self.fake.clock))
        monkeypatch.setattr("boxmunge.log.log_error", lambda component, text, paths: self.logged.append(text))
        monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, text, **kw: self.alerts.append((title, text)))
        self.to(A)

    def to(self, digest: str) -> None:
        self.monkeypatch.setattr(service, "ensure_image", lambda paths, pin, release: Verified(digest, "0.1.0", False))
        self.later(minutes=5)
        self.lines.clear()
        service.start(self.paths, docker=self.docker, prepare_host=lambda p: None,
                      backups_factory=lambda p: self.backups(), progress=self.lines.append)

    @property
    def runs(self) -> str:
        return self.docker.image.removeprefix(IMAGE)

    def snapshots(self, realm: str = "shop") -> list[dict]:
        return self.store.snapshot_records(realm)


@pytest.fixture
def box(tmp_path, monkeypatch):
    return SwitchBox(tmp_path, monkeypatch)


@pytest.fixture
def upgraded(box):
    box.to(B)
    assert box.runs == B and box.alerts == []
    box.lines.clear()
    return box


# ---- what fails ----------------------------------------------------------------------------------

def _container_stopped(box, m):
    def encrypt(in_fd, out_fd):
        raise BackupError(STOPPED)
    m.setattr(box.store.cipher, "encrypt", encrypt, raising=False)


def _answer_not_read(box, m):
    real = box.fake._run

    def newer(req_id, op, args):
        answer = real(req_id, op, args)
        if op == "journal.export":
            answer["result"]["files"][-1]["surprise"] = "done"
        return answer
    m.setattr(box.fake, "_run", newer)


def _unhealthy(box, m):
    m.setattr(box.docker, "health", lambda name: "unhealthy" if box.runs == B else "healthy")


def _offbox_down(box, m):
    m.setattr(box.offbox, "fail", True)


FAULTS = {"container stopped": (_container_stopped, STOPPED, BackupError),
          "answer not read": (_answer_not_read, "surprise is not a known field", IdentityRefusal),
          "unhealthy": (_unhealthy, "did not become healthy", CollectError),
          "off-box down": (_offbox_down, "remote unreachable", OffboxError)}


@pytest.mark.parametrize("fault", FAULTS)
def test_a_switch_back_completes_without_fresh_snapshots(upgraded, monkeypatch, fault):
    [before] = upgraded.snapshots()
    breaks, reason, _error = FAULTS[fault]
    with monkeypatch.context() as m:
        breaks(upgraded, m)
        upgraded.to(A)
    assert upgraded.runs == A
    assert [(s["from"], s["to"], s["state"]) for s in read_switches(upgraded.store)] == [(A, B, "done"), (B, A, "done")]
    [(title, text)] = upgraded.alerts                       # one alert, the same words as the one line
    assert title == switch_back.TITLE and upgraded.lines.count(text) == 1
    assert reason in text and f"stand in: shop ({before['taken_at']})." in text
    assert "nothing was switched" not in text and "\n" not in text
    assert upgraded.logged == [text]


@pytest.mark.parametrize("fault", FAULTS)
def test_the_same_failure_stops_a_forward_switch_with_the_old_image_serving(upgraded, monkeypatch, fault):
    breaks, _reason, error = FAULTS[fault]
    calls = len(upgraded.docker.calls)
    with monkeypatch.context() as m:
        breaks(upgraded, m)
        with pytest.raises(error):
            upgraded.to(C)
    assert upgraded.runs == B and not any(c[0] == "stop" for c in upgraded.docker.calls[calls:])
    assert len(read_switches(upgraded.store)) == 1 and upgraded.alerts == []


def test_a_realm_created_since_the_upgrade_is_named(upgraded, monkeypatch):
    upgraded.deploy("blog", manifest("blog"))
    with monkeypatch.context() as m:
        _container_stopped(upgraded, m)
        upgraded.to(A)
    [(_title, text)] = upgraded.alerts
    assert upgraded.runs == A and "stands in for blog (a realm created since" in text
    assert list(read_switches(upgraded.store)[-1]["kept"]) == ["shop"]


def test_a_switch_back_that_can_take_fresh_snapshots_says_nothing_more(upgraded):
    upgraded.to(A)
    assert upgraded.runs == A and upgraded.alerts == []
    assert [r["for_pin"] for r in upgraded.snapshots()] == [B, A]


def test_a_switch_back_that_did_not_start_can_be_tried_again(upgraded, monkeypatch):
    upgraded.docker.broken = (A,)
    with pytest.raises(service.start_errors(), match="runs again"):
        upgraded.to(A)
    assert upgraded.runs == B
    upgraded.docker.broken = ()
    _container_stopped(upgraded, monkeypatch)
    upgraded.to(A)
    assert upgraded.runs == A and len(upgraded.alerts) == 1


# ---- which switches are one ----------------------------------------------------------------------

def _switches(*rows):
    return [{"from": f, "to": t, "at": "2026-01-01T00:00:00Z", "state": state} for f, t, state in rows]


@pytest.mark.parametrize("rows, running, to, undone", [
    ([], B, A, None),
    ([(A, B, "done")], B, A, 0),
    ([(A, B, "pending")], B, A, 0),                          # killed part-way
    ([(A, B, "done")], B, C, None),
    ([(A, B, "failed")], A, B, None),                        # the upgrade again
    ([(A, B, "done"), (B, A, "failed")], B, A, 0),           # the switch-back again
    ([(A, B, "done"), (B, A, "pending")], B, A, 0),
    ([(A, B, "done"), (B, C, "done")], B, A, None),
    ([(A, B, "done"), (B, A, "done")], A, B, None),          # the upgrade again, after going back
    ([(A, B, "done"), (B, A, "done"), (A, B, "done")], B, A, 2),
])
def test_only_the_latest_switch_that_took_effect_is_undone(rows, running, to, undone):
    switches = _switches(*rows)
    assert switch_back.undone_switch(switches, running, to) == (None if undone is None else switches[undone])


def test_the_upgrade_again_after_going_back_is_as_strict_as_the_first(upgraded, monkeypatch):
    upgraded.to(A)
    _offbox_down(upgraded, monkeypatch)
    with pytest.raises(OffboxError, match="nothing was switched"):
        upgraded.to(B)
    assert upgraded.runs == A


def test_a_kept_snapshot_never_stands_in_on_a_later_switch(upgraded, monkeypatch):
    """The newer image served the realm since, so it is only the owner's restore point."""
    with monkeypatch.context() as m:
        _container_stopped(upgraded, m)
        upgraded.to(A)
    upgraded.fake.set_state("shop", "store_not_migrated")
    with pytest.raises(CollectError, match="no pre-upgrade snapshot from the last identity image switch"):
        upgraded.to(C)


# ---- what is kept --------------------------------------------------------------------------------

@pytest.mark.parametrize("fresh", [True, False])
def test_the_stand_in_is_kept_while_the_older_image_runs(upgraded, monkeypatch, fresh):
    [before] = upgraded.snapshots()
    with monkeypatch.context() as m:
        if not fresh:
            _container_stopped(upgraded, m)
        upgraded.to(A)
    assert pins_covered(read_switches(upgraded.store), before) == {A, B}
    assert A not in superseded_pins(upgraded.store)
    upgraded.later(days=60)
    tick(upgraded.backups())                                # its shipping run prunes
    upgraded.backups().prune()
    assert before["file"] in [r["file"] for r in upgraded.snapshots()]
    upgraded.to(C)                                          # off the older image: the clock starts now
    upgraded.later(seconds=PRE_UPGRADE_GRACE.total_seconds() - 60)
    upgraded.backups().prune()
    assert before["file"] in [r["file"] for r in upgraded.snapshots()]
    upgraded.fake.clock += timedelta(days=1)
    upgraded.backups().prune()
    assert before["file"] not in [r["file"] for r in upgraded.snapshots()]


@pytest.mark.parametrize("fault", [None, "container stopped", "answer not read", "off-box down"])
def test_restore_pre_upgrade_picks_a_snapshot_the_older_image_reads(upgraded, monkeypatch, fault):
    """The newer image migrated the realm (schema 5); the older one reads 4."""
    [before] = upgraded.snapshots()
    upgraded.fake.store_schema = 5
    with monkeypatch.context() as m:
        if fault:
            FAULTS[fault][0](upgraded, m)
        upgraded.to(A)
    upgraded.fake.store_schema = 4
    run = Run(upgraded)
    assert run("shop", "--pre-upgrade", "--yes") == 0
    assert f"Restoring realm shop from {before['file']}" in run.text()


# ---- nothing half-done ---------------------------------------------------------------------------

@pytest.mark.parametrize("fault", ["container stopped", "answer not read"])
def test_failed_snapshots_leave_nothing_behind_and_the_next_run_works(upgraded, monkeypatch, fault):
    before = upgraded.snapshots()
    with monkeypatch.context() as m:
        FAULTS[fault][0](upgraded, m)
        upgraded.to(A)
    assert upgraded.snapshots() == before                   # none without the journal copy that follows it
    assert upgraded.export_names() == []
    assert upgraded.store.lone_payloads(upgraded.store.snapshots("shop")) == []
    assert set(upgraded.store.read_json(STATE, empty_state())) == set(empty_state())
    upgraded.later(days=1, minutes=5)
    state, _ = tick(upgraded.backups())
    assert state["errors"] == [] and state["sync_error"] is None and state["unshipped"] == []
    upgraded.to(C)                                          # and the lock is free
    assert upgraded.runs == C


def test_a_run_that_fails_keeps_the_journal_copies_it_queued_for_off_box(two_journals):
    box, queued = two_journals
    assert queued and all(step in box.store.read_json(STATE, empty_state())["unshipped"] for step in queued)


@pytest.fixture
def two_journals(upgraded, monkeypatch):
    from boxmunge.identity.backup import Backups
    from tests.identity.export_faults import report
    upgraded.deploy("blog", manifest("blog"))
    report(monkeypatch, upgraded.fake, "blog", copied=False)
    steps, real = [], Backups.export_journals

    def export_journals(self, names):
        out = real(self, names)
        steps.extend(s for s in self.unshipped if s.startswith("latest "))
        return out
    monkeypatch.setattr(Backups, "export_journals", export_journals)
    with pytest.raises(CollectError, match="Realm blog.*nothing was switched"):
        upgraded.to(C)
    return upgraded, steps


def test_a_malformed_switch_record_is_refused_naming_the_file(box):
    box.store.write_json(SWITCHES, {"switches": [{"from": A}]})
    with pytest.raises(RootDirError, match=f"{SWITCHES}.*Correct it as root, or remove the file"):
        box.to(B)
    assert box.runs == A


def test_records_from_before_kept_are_read(box):
    record_switch(box.store, A, B, box.fake.clock, state="pending")
    rows = read_switches(box.store)
    del rows[0]["kept"]
    box.store.write_json(SWITCHES, {"switches": rows})
    finish_switch(box.store, "done", box.fake.clock)
    assert superseded_pins(box.store) == {A: box.fake.clock}


# ---- the platform's re-apply ---------------------------------------------------------------------

def _apply(box, m, digest):
    m.setattr(platform_services, "_systemctl", lambda *a: SimpleNamespace(returncode=0))
    start = service.start
    m.setattr(service, "start", lambda paths, progress, **kw: start(paths, progress=progress, **kw or {
        "docker": box.docker, "prepare_host": lambda p: None, "backups_factory": lambda p: box.backups()}))
    m.setattr(service, "ensure_image", lambda paths, pin, release: Verified(digest, "0.1.0", False))
    platform_services._apply_identity_pin(box.paths)


def test_an_apply_with_the_system_container_stopped_keeps_the_old_image_and_says_so(upgraded, monkeypatch, capsys):
    with monkeypatch.context() as m:
        _container_stopped(upgraded, m)
        _apply(upgraded, m, C)
    assert upgraded.runs == B
    err = capsys.readouterr().err
    assert "WARNING: The identity service was not moved to this release's image: " in err and STOPPED in err
    assert f"sudo systemctl restart {host_paths.UNIT}" in err


def test_a_rollbacks_re_apply_with_the_system_container_stopped_completes(upgraded, monkeypatch, capsys):
    with monkeypatch.context() as m:
        _container_stopped(upgraded, m)
        _apply(upgraded, m, A)
    assert upgraded.runs == A and "not moved" not in capsys.readouterr().err
