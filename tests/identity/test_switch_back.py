# SPDX-License-Identifier: Apache-2.0
"""Going back to an earlier identity image: it completes even when the fresh snapshots
can't be taken, and any other switch still stops there."""
from __future__ import annotations

from datetime import timedelta
from functools import partial
from types import SimpleNamespace

import pytest

from boxmunge import platform_services
from boxmunge.backup import BackupError
from boxmunge.identity import host_paths, idp_starting, image_switch, service, switch_back
from boxmunge.identity.admin_client import IdentityRefusal
from boxmunge.identity.backup_retention import PRE_UPGRADE_GRACE
from boxmunge.identity.backup_state import STATE, CollectError, empty_state
from boxmunge.identity.switch_records import (
    SWITCHES, finish_switch, pins_covered, read_switches, record_switch, superseded_pins)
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
RELEASES = {A: "0.13.9", B: "0.14.0", C: "0.14.1"}      # each release pins one image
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
        self.monkeypatch, self.schemas, self.warned = monkeypatch, {}, []
        health = self.fake.op_health

        def op_health(args):
            """Each realm at the schema `schemas` gives it, or the fake's."""
            answer = health(args)
            for row in answer["realms"]:
                row["store_schema"] = self.schemas.get(row["realm"], row["store_schema"])
            return answer
        monkeypatch.setattr(self.fake, "op_health", op_health)
        monkeypatch.setattr("boxmunge.log.log_warning", lambda component, text, paths, **kw: self.warned.append(text))
        monkeypatch.setattr(service, "box_pin", lambda: None)
        monkeypatch.setattr(service, "_admin", lambda: self.backups().idp)
        waited = []                                   # the waits for an answer take no time
        monkeypatch.setattr(idp_starting, "sleep", waited.append)
        monkeypatch.setattr(idp_starting, "clock", lambda: float(sum(waited)))
        monkeypatch.setattr(image_switch, "switch", partial(image_switch.switch, now=lambda: self.fake.clock))
        monkeypatch.setattr("boxmunge.log.log_error", lambda component, text, paths: self.logged.append(text))
        monkeypatch.setattr("boxmunge.notify.notify", lambda paths, title, text, **kw: self.alerts.append((title, text)))
        self.to(A)

    def to(self, digest: str, release: str | None = None) -> None:
        """Start the service on `release`, whose pin is `digest`."""
        self.monkeypatch.setattr(service, "_release", lambda: release or RELEASES[digest])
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


def _health_refused(box, m):
    health, image = box.fake.op_health, box.runs

    def refused(args):
        if box.runs == image:
            raise IdentityRefusal("health", "internal", None, "no answer", "Look.")
        return health(args)
    m.setattr(box.fake, "op_health", refused)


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
    return [{"from": f, "to": t, "at": "2026-01-01T00:00:00Z", "state": state, "release": release}
            for f, t, state, release in rows]


UP, UP2, DOWN = (A, B, "done", "0.14.0"), (B, C, "done", "0.14.1"), (B, A, "done", "0.13.9")


@pytest.mark.parametrize("rows, running, to, release, away", [
    ([], B, A, "0.13.9", None),
    ([UP], B, A, "0.13.9", 0),                               # a rollback
    ([(A, B, "pending", "0.14.0")], B, A, "0.13.9", 0),      # the upgrade was killed part-way
    ([UP], B, C, "0.13.9", None),
    ([(A, B, "failed", "0.14.0")], A, B, "0.14.0", None),    # the upgrade again
    ([UP, (B, A, "failed", "0.13.9")], B, A, "0.13.9", 0),   # the rollback again
    ([UP, (B, A, "pending", "0.13.9")], B, A, "0.13.9", 0),
    ([UP, (B, C, "done", "0.14.1")], B, A, "0.13.9", None),  # B isn't what the latest switch started
    ([UP, UP2], C, A, "0.13.9", 0),                          # a rollback over two releases
    ([UP, UP2, (C, B, "done", "0.14.0")], B, A, "0.13.9", 0),       # or one release at a time
    ([UP, UP2, (C, B, "failed", "0.14.0")], C, B, "0.14.0", 1),
    ([UP, UP2, (C, A, "pending", "0.13.9")], C, A, "0.13.9", 0),
    ([UP2], C, A, "0.13.9", None),                           # an image with no record of serving here
    ([(A, C, "failed", "0.14.1"), UP2], C, A, "0.13.9", None),
    ([UP, DOWN], A, B, "0.14.0", None),                      # the upgrade again, after a rollback
    ([UP, DOWN, UP], B, A, "0.13.9", 2),                     # a second rollback
    ([UP], B, A, "0.14.1", None),                            # a newer release returns to the earlier image
    ([UP, (B, A, "done", "0.14.1")], A, B, "0.14.0", 1),     # and is itself rolled back
    ([UP], B, A, "0.14.0", None),                            # the same release
    ([DOWN], A, B, "0.14.0", None),                          # a history that lost its first record
    ([UP, UP], B, A, "0.13.9", 1),
    ([(A, B, "done", "0.14.0-rc.6")], B, A, "0.14.0-rc.5", 0),
    ([(A, B, "done", "0.14.0-rc.10")], B, A, "0.14.0-rc.9", 0),
    ([UP], B, A, "0.14.0-rc.6", 0),
    ([(A, B, "done", "0.14.0-rc.5")], B, A, "0.14.0-rc.6", None),
    ([(A, B, "done", "0.14.0-rc.6")], B, A, "0.14.0", None),
    ([(A, B, "done", None)], B, A, "0.13.9", None),
    ([(A, B, "done", "next")], B, A, "0.13.9", None),
    ([(A, B, "done", 14)], B, A, "0.13.9", None),
    ([UP], B, A, "unknown", None),
    ([UP], B, A, "0.0.0", None),                             # a package without metadata
])
def test_only_an_older_release_goes_back_to_an_image_that_served_here(rows, running, to, release, away):
    switches = _switches(*rows)
    found = switch_back.switch_away(switches, running, to, release)
    assert found is (None if away is None else switches[away])


def test_each_switch_records_the_release_that_made_it(upgraded):
    upgraded.to(A)
    assert [s["release"] for s in read_switches(upgraded.store)] == ["0.14.0", "0.13.9"]


@pytest.mark.parametrize("release", ["0.14.0", "0.14.1"])
def test_a_release_that_is_not_older_needs_fresh_snapshots_to_return_to_an_earlier_image(
        upgraded, monkeypatch, release):
    _offbox_down(upgraded, monkeypatch)
    with pytest.raises(OffboxError, match="nothing was switched"):
        upgraded.to(A, release)
    assert upgraded.runs == B and upgraded.alerts == []


def test_a_record_without_a_release_needs_fresh_snapshots(upgraded, monkeypatch):
    rows = read_switches(upgraded.store)
    del rows[0]["release"]
    upgraded.store.write_json(SWITCHES, {"switches": rows})
    _offbox_down(upgraded, monkeypatch)
    with pytest.raises(OffboxError, match="nothing was switched"):
        upgraded.to(A)
    assert upgraded.runs == B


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


# ---- a rollback over several releases ------------------------------------------------------------

@pytest.mark.parametrize("steps", [(B, A), (A,)])
def test_a_rollback_over_two_releases_uses_the_snapshots_from_when_the_box_left_that_image(
        upgraded, monkeypatch, steps):
    upgraded.to(C)
    first, second = upgraded.snapshots()
    assert (first["for_pin"], second["for_pin"]) == (B, C)
    with monkeypatch.context() as m:
        _offbox_down(upgraded, m)
        for step in steps:
            upgraded.to(step)
    assert upgraded.runs == A and len(upgraded.alerts) == len(steps)
    assert f"stand in: shop ({first['taken_at']})." in upgraded.alerts[-1][1]
    assert read_switches(upgraded.store)[-1]["kept"] == {"shop": first["file"]}
    upgraded.later(days=60)
    upgraded.backups().prune()
    assert first["file"] in [r["file"] for r in upgraded.snapshots()]


@pytest.mark.parametrize("state", ["done", "pending"])
def test_the_first_upgrades_snapshot_is_kept_while_the_image_it_was_for_runs_again(upgraded, state):
    """`pending`: the rollback was killed once the older image ran, before its record was finished."""
    upgraded.fake.clock += timedelta(minutes=5)
    [first] = upgraded.snapshots()
    upgraded.to(C)
    upgraded.to(B)
    rows = read_switches(upgraded.store)
    rows[-1]["state"] = state
    upgraded.store.write_json(SWITCHES, {"switches": rows})
    upgraded.later(days=60)
    upgraded.backups().prune()
    assert B not in superseded_pins(upgraded.store)
    assert first["file"] in [r["file"] for r in upgraded.snapshots()]


def test_a_rollback_to_an_image_that_never_served_here_needs_fresh_snapshots(upgraded, monkeypatch):
    _offbox_down(upgraded, monkeypatch)
    with pytest.raises(OffboxError, match="nothing was switched"):
        upgraded.to(C, "0.13.8")
    assert upgraded.runs == B and upgraded.alerts == []


def test_going_back_and_forth_only_the_ways_back_go_ahead_without_snapshots(upgraded, monkeypatch):
    for _ in range(2):
        with monkeypatch.context() as m:
            _offbox_down(upgraded, m)
            upgraded.to(A)
            assert upgraded.runs == A
            with pytest.raises(OffboxError, match="nothing was switched"):
                upgraded.to(B)
            assert upgraded.runs == A
        upgraded.to(B)
    assert upgraded.runs == B and len(upgraded.alerts) == 2


# ---- the stores' schemas -------------------------------------------------------------------------

def _id(box, realm):
    return box.fake.realms[realm].realm_id


def test_each_switch_records_every_realms_schema_before_it(upgraded):
    upgraded.schemas["shop"] = 5
    upgraded.to(A)
    assert [s["schemas"] for s in read_switches(upgraded.store)] == [
        {_id(upgraded, "shop"): 4}, {_id(upgraded, "shop"): 5}]


@pytest.mark.parametrize("schema", [4, 5])
def test_a_rollback_goes_ahead_whether_or_not_the_newer_image_migrated_the_store(upgraded, monkeypatch, schema):
    upgraded.schemas["shop"] = schema
    _offbox_down(upgraded, monkeypatch)
    upgraded.to(A)
    [(_title, text)] = upgraded.alerts
    assert upgraded.runs == A and "couldn't check" not in text and upgraded.warned == []


@pytest.fixture
def repinned(upgraded):
    """0.14.0's image migrated shop to schema 5; 0.14.1 went back to the earlier image, which makes stores at 4."""
    upgraded.schemas["shop"] = 5
    upgraded.to(A, "0.14.1")
    assert upgraded.runs == A and upgraded.alerts == []
    return upgraded


@pytest.mark.parametrize("realm", ["blog", "shop"])
def test_a_store_the_image_gone_back_to_would_migrate_needs_fresh_snapshots(repinned, monkeypatch, realm):
    if realm == "blog":
        repinned.deploy("blog", manifest("blog"))           # created since
    else:
        repinned.schemas["shop"] = 4                        # restored since
    with monkeypatch.context() as m:
        _offbox_down(repinned, m)
        with pytest.raises(OffboxError, match="nothing was switched"):
            repinned.to(B)
        assert repinned.runs == A and repinned.alerts == []
        assert [w for w in repinned.warned if f"migrate the stored data of {realm}." in w]
    repinned.to(B)
    assert repinned.runs == B


def test_a_realm_that_was_already_behind_under_the_older_image_does_not_stop_the_way_back(box, monkeypatch):
    box.deploy("blog", manifest("blog"))
    box.schemas["shop"] = 3                                 # its own migration failed earlier
    box.to(B)
    _offbox_down(box, monkeypatch)
    box.to(A)
    assert box.runs == A and len(box.alerts) == 1 and box.warned == []


UNCHECKED = "Boxmunge couldn't check whether the older image would change the stored data of shop."


def _no_schemas_saved(box, m):
    rows = read_switches(box.store)
    del rows[0]["schemas"]
    box.store.write_json(SWITCHES, {"switches": rows})


def _schema_null(box, m):
    box.fake.set_state("shop", "awaiting_finalise")


def _paused(box) -> list[str]:
    """The alert each switch gives for shop while it waits for a restore to be finished."""
    if box.fake.realms["shop"].state != "awaiting_finalise":
        return []
    return ["Sign-in for realm shop is paused: it waits for a restore to be finished. Finish it with: sudo "
            "boxmunge-server identity restore shop <snapshot> (without a name it lists them)."]


def test_a_realm_awaiting_finalise_does_not_stop_the_way_back(upgraded):
    """No fresh snapshot is taken: the ones from before the upgrade stand in, and the alert says which realm."""
    upgraded.fake.set_state("shop", "awaiting_finalise")
    upgraded.to(A)
    assert upgraded.runs == A
    [text, *paused] = [text for _title, text in upgraded.alerts]
    assert paused == _paused(upgraded) != []
    assert "Realm shop is paused until a restore of it is finished" in text and "nothing was switched" not in text
    assert "sudo boxmunge-server identity restore shop" in text


@pytest.mark.parametrize("cause, fresh", [(_no_schemas_saved, True), (_no_schemas_saved, False),
                                          (_health_refused, True), (_health_refused, False),
                                          (_schema_null, False)])      # a waiting realm has no fresh one
def test_a_schema_that_cannot_be_compared_is_said_and_does_not_stop_the_way_back(upgraded, monkeypatch, cause, fresh):
    with monkeypatch.context() as m:
        cause(upgraded, m)
        if not fresh:
            _offbox_down(upgraded, m)
        upgraded.to(A)
    assert upgraded.runs == A
    if fresh:
        assert [text for _title, text in upgraded.alerts] == _paused(upgraded)
        assert upgraded.warned[-1] == UNCHECKED
    else:
        [text, *paused] = [text for _title, text in upgraded.alerts]
        assert paused == _paused(upgraded)
        assert text.endswith(UNCHECKED) and upgraded.lines.count(text) == 1 and upgraded.logged == [text, *paused]


def test_an_image_that_is_down_is_said_with_the_check_it_prevented(upgraded, monkeypatch):
    with monkeypatch.context() as m:
        _unhealthy(upgraded, m)
        upgraded.to(A)
    [(_title, text)] = upgraded.alerts
    assert upgraded.runs == A and text.endswith(UNCHECKED)


@pytest.mark.parametrize("now, saved, lower, unchecked", [
    ({"s": 4, "b": 4}, {"s": 4, "b": 4}, [], []),
    ({"s": 5, "b": 4}, {"s": 4, "b": 4}, [], []),
    ({"s": 3, "b": 4}, {"s": 3, "b": 4}, [], []),
    ({"s": 4, "b": 5}, {"s": 5, "b": 4}, ["shop"], []),
    ({"s": 5, "b": 4}, {"s": 5}, ["blog"], []),              # created since: against the highest
    ({"s": 5, "b": 4}, {"s": 5, "b": None}, [], ["blog"]),
    ({"s": 5, "b": None}, {"s": 5, "b": 5}, [], ["blog"]),
    ({"s": 5}, {"s": 5}, [], ["blog"]),
    ({"s": 5, "b": 4}, {}, [], ["blog", "shop"]),
    ({"s": 5, "b": 4}, None, [], ["blog", "shop"]),
])
def test_each_realm_is_compared_with_its_own_schema(now, saved, lower, unchecked):
    assert switch_back.compare(now, saved, {"shop": "s", "blog": "b"}) == (lower, unchecked)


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
    m.setattr(service, "_release", lambda: RELEASES[digest])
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
