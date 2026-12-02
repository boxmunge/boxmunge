# SPDX-License-Identifier: Apache-2.0
"""The decision cores: pin, unpin and approve (supply_chain.decide)."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import boxmunge.supply_chain.decide as decide
from boxmunge.lifecycle import Block, BlockReason
from boxmunge.supply_chain.decisions import pinned_services, read_decisions
from boxmunge.supply_chain.inflight import InFlight, Pending, write_inflight
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger
from boxmunge.supply_chain.registry_probe import ProbeError

NAME = "myapp"
NOW = datetime(2026, 12, 3, 3, 10, tzinfo=timezone.utc)
D_OLD, D_NEW, D_NEWER = ("sha256:" + c * 64 for c in "abc")
IMAGE = "sha256:" + "f" * 64
PG, REDIS = "postgres:16-alpine", "redis:7"


def _entry(seen: tuple[Seen, ...] = (), how: str = "deploy", ref: str = PG) -> Entry:
    t0 = NOW - timedelta(days=5)
    repo = "docker.io/library/" + ref.split(":")[0]
    return Entry(ref=ref, repository=repo, approved=Approval(D_OLD, how, t0), image_id=IMAGE,
                 seen=(Seen(D_OLD, t0, t0), *seen), last_failed=None, verified=None)


def _ledger(paths, **services: Entry) -> None:
    update_ledger(paths, NAME, lambda _: Ledger(NAME, services, {}))


@dataclass
class Box:
    """What the cores see: the host config, the manifest, the digest each
    tag names now; every apply recorded instead of run."""

    config: dict[str, Any] = field(default_factory=lambda: {
        "container_updates": {}, "security": {"cooldown_hours": 24}})
    manifest: dict[str, Any] = field(default_factory=lambda: {"project": NAME})
    tags: dict[str, str] = field(default_factory=dict)
    # The registry services the deployed model declares (container-update's
    # inventory).
    declared: frozenset[str] = frozenset({"db", "cache"})
    applied: list[tuple[dict, str]] = field(default_factory=list)


@pytest.fixture
def box(paths, monkeypatch) -> Box:
    b = Box()
    paths.project_dir(NAME).mkdir(parents=True)
    paths.project_manifest(NAME).write_text(f"project: {NAME}\n")
    monkeypatch.setattr(decide, "_config", lambda paths: b.config)
    monkeypatch.setattr("boxmunge.container_update_targets.load_manifest",
                        lambda path: b.manifest)
    monkeypatch.setattr(decide, "drift_texts", lambda paths, project, ledger: ())
    monkeypatch.setattr(decide, "_declared", lambda target: b.declared)
    monkeypatch.setattr(decide, "_now", lambda: NOW)

    def probe(ref: str) -> str:
        if ref not in b.tags:
            raise ProbeError(f"{ref}: registry said 429")
        return b.tags[ref]
    monkeypatch.setattr(decide, "_probe", probe)

    def apply(paths, target, digests, how):
        assert (target.name, target.cooldown_hours) == (NAME, _hours(b))
        b.applied.append((dict(digests), how))
        return {"status": "succeeded", "reason": None, "applied": sorted(digests)}
    monkeypatch.setattr(decide, "apply_digests", apply)
    return b


def _hours(b: Box) -> int:
    return (b.manifest.get("security") or b.config["security"])["cooldown_hours"]


def _pinned(paths, *services: str) -> None:
    for service in services:
        assert decide.pin_locked(paths, NAME, service, "hold", "operator") == 0


def test_pin_holds_service_at_approved(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    assert decide.pin_locked(paths, NAME, "db", "hold for the migration", "operator") == 0
    assert pinned_services(paths, NAME) == {"db"}
    (pin,) = read_decisions(paths, NAME)
    assert (pin.kind, pin.service, pin.digest, pin.repository, pin.actor, pin.reason) == (
        "pin", "db", D_OLD, "docker.io/library/postgres", "operator", "hold for the migration")
    assert D_OLD in capsys.readouterr().out
    # A second pin is refused, and the ledger is untouched.
    assert decide.pin_locked(paths, NAME, "db", "again", "operator") == 1
    assert "already pinned" in capsys.readouterr().err
    assert len(read_decisions(paths, NAME)) == 1
    assert read_ledger(paths, NAME).services["db"].approved.digest == D_OLD


def test_pin_refuses_what_it_cannot_hold(paths, box, capsys) -> None:
    _ledger(paths, db=_entry(), cache=_entry(how="compose"))
    assert decide.pin_locked(paths, NAME, "web", "hold", "operator") == 1
    assert "no registry service web" in capsys.readouterr().err
    assert decide.pin_locked(paths, NAME, "cache", "hold", "operator") == 1
    assert "compose file names the digest" in capsys.readouterr().err
    assert decide.pin_locked(paths, NAME, "db", "   ", "operator") == 1
    assert "reason" in capsys.readouterr().err
    assert read_decisions(paths, NAME) == ()


def test_pin_and_unpin_report_a_corrupt_record(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    paths.supply_chain_decisions(NAME).parent.mkdir(parents=True, exist_ok=True)
    paths.supply_chain_decisions(NAME).write_text("{not json")
    assert decide.pin_locked(paths, NAME, "db", "hold", "operator") == 1
    assert capsys.readouterr().err.startswith("ERROR: ")
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 1
    assert capsys.readouterr().err.startswith("ERROR: ")


def test_unpin_returns_service_to_cooldown(paths, box, capsys, monkeypatch) -> None:
    _ledger(paths, db=_entry())
    decide.pin_locked(paths, NAME, "db", "hold for the migration", "agent:claude")
    capsys.readouterr()
    logged = []
    monkeypatch.setattr(decide, "log_operation",
                        lambda c, m, p, **kw: logged.append(kw["detail"]))
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 0
    assert pinned_services(paths, NAME) == frozenset()
    assert read_decisions(paths, NAME) == ()
    assert "after the 24h cooldown" in capsys.readouterr().out
    (detail,) = logged
    assert detail["actor"] == "operator"
    assert [(p["actor"], p["reason"]) for p in detail["pins"]] == [
        ("agent:claude", "hold for the migration")]
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 1
    assert "db is not pinned" in capsys.readouterr().err


def test_unpin_of_a_service_its_compose_file_pins_says_so(paths, box, capsys) -> None:
    """pin says "pinned already: its compose file names the digest"; unpin
    said "is not pinned" of the same service (live smoke)."""
    _ledger(paths, cache=_entry(how="compose"))
    assert decide.unpin_locked(paths, NAME, "cache", "operator") == 1
    err = capsys.readouterr().err
    assert "is pinned by its compose file" in err and "only a deploy moves it" in err
    assert "not pinned" not in err


@pytest.mark.parametrize("where", ["box", "project"])
def test_unpin_with_updates_off_promises_no_nightly(paths, box, capsys, where) -> None:
    _ledger(paths, db=_entry())
    _pinned(paths, "db")
    capsys.readouterr()
    (box.config if where == "box" else box.manifest)["container_updates"] = {"enabled": False}
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 0
    out = capsys.readouterr().out
    assert f"container updates are off for {'the box' if where == 'box' else NAME}" in out
    assert "nothing moves it until a deploy" in out
    assert "container-update applies" not in out


def test_approve_applies_pending_and_records_how_approve(paths, box, capsys) -> None:
    # db: D_NEW and D_NEWER both soaked: the newest wins. cache: D_NEW soaked.
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),
                              Seen(D_NEWER, NOW - timedelta(hours=30), NOW - timedelta(hours=30)))),
            cache=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),), ref=REDIS))
    box.tags = {PG: D_NEWER, REDIS: D_NEW}
    _pinned(paths, "db", "cache")
    assert decide.approve_locked(paths, NAME, None, "agent:claude") == 0
    assert box.applied == [({"cache": D_NEW, "db": D_NEWER}, "approve")]
    # Naming one applies only that one; the pins stay.
    assert decide.approve_locked(paths, NAME, "cache", "operator") == 0
    assert box.applied[-1] == ({"cache": D_NEW}, "approve")
    assert pinned_services(paths, NAME) == {"db", "cache"}


def test_approve_does_not_apply_a_soaked_digest_the_tag_no_longer_names(paths, box, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=1)),)))
    box.tags = {PG: D_NEWER}   # first seen by this approve: it starts its cooldown
    _pinned(paths, "db")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    assert box.applied == []
    err = capsys.readouterr().err
    assert f"the tag no longer names {D_NEW}" in err and "not applied" in err
    assert [s.digest for s in read_ledger(paths, NAME).services["db"].seen] == [
        D_OLD, D_NEW, D_NEWER]


def test_approve_of_an_unpinned_service_does_not_promise_a_digest_the_tag_left(
        paths, box, capsys) -> None:
    # D_NEW soaked and named through its window; the last probe saw the tag
    # back on the approved digest.
    entry = _entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=1)),))
    _ledger(paths, db=replace(entry, seen=tuple(
        replace(s, last_seen=NOW - timedelta(hours=1)) if s.digest == D_OLD else s
        for s in entry.seen)))
    box.tags = {PG: D_OLD}
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    err = capsys.readouterr().err
    assert "no longer names it" in err and "applies it at its next run" not in err


def test_approve_prints_each_held_service_still_soaking(paths, box, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),)),
            cache=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),), ref=REDIS))
    box.tags = {PG: D_NEW, REDIS: D_NEW}
    _pinned(paths, "db", "cache")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]
    assert f"cache: {D_NEW} is in cooldown until 2026-12-04T00:10:00Z" in capsys.readouterr().out


def test_approve_never_skips_the_cooldown_for_a_pinned_service(paths, box, capsys) -> None:
    """Pin then approve is no way around the cooldown: a digest still
    soaking is not pending."""
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),)))
    box.tags = {PG: D_NEW}
    _pinned(paths, "db")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, "db", "agent:claude") == 1
    assert "in cooldown until 2026-12-04T00:10:00Z" in capsys.readouterr().err
    assert box.applied == []


def test_approve_with_the_cooldown_off_takes_what_the_tag_names_now(paths, box, capsys) -> None:
    box.config["security"]["cooldown_hours"] = 0
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),)))
    _pinned(paths, "db")
    capsys.readouterr()
    # The tag moved back to the approved digest: nothing to approve.
    box.tags = {PG: D_OLD}
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "the cooldown is off" in capsys.readouterr().err
    assert box.applied == []
    box.tags = {PG: D_NEW}
    assert decide.approve_locked(paths, NAME, None, "operator") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]


def test_approve_refuses_a_soaking_auto_service_and_names_skip_cooldown(
        paths, box, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),)))
    assert decide.approve_locked(paths, NAME, "db", "agent:claude") == 1
    assert capsys.readouterr().err.strip() == (
        "ERROR: db is not pinned: it is in cooldown until 2026-12-04T00:10:00Z and "
        "container-update applies it then. The operator can apply it now with: "
        "boxmunge supply-chain skip-cooldown myapp db --reason ...")
    assert box.applied == []


def test_approve_with_nothing_pending_says_so_exit_1(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    box.tags = {PG: D_OLD}
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "nothing to approve" in capsys.readouterr().err   # nothing pinned
    _pinned(paths, "db")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "nothing to approve" in capsys.readouterr().err
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    assert "nothing to approve" in capsys.readouterr().err
    assert box.applied == []


def test_approve_all_skips_a_held_service_compose_now_pins(paths, box, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),)))
    _pinned(paths, "db")
    _ledger(paths, db=_entry(how="compose"))   # a later deploy wrote the digest
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "no service is pinned" in capsys.readouterr().err


def test_approve_of_a_service_not_in_the_ledger(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    assert decide.approve_locked(paths, NAME, "web", "operator") == 1
    assert "no registry service web" in capsys.readouterr().err


def _soaked_and_pinned(paths, box) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),)))
    box.tags = {PG: D_NEW}
    _pinned(paths, "db")


def test_approve_refuses_a_blocked_project_with_its_message(paths, box, capsys,
                                                            monkeypatch) -> None:
    _soaked_and_pinned(paths, box)
    block = Block(BlockReason.QUARANTINED, {}, "Project 'myapp' is CVE-quarantined (X).",
                  "skipped")
    monkeypatch.setattr(decide, "is_blocked", lambda project, paths: block)
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    captured = capsys.readouterr()
    assert "ERROR: Project 'myapp' is CVE-quarantined (X)." in captured.err
    assert "Refused to approve for quarantined project 'myapp'" in captured.err
    assert box.applied == []


def test_approve_refuses_a_monitor_stopped_project(paths, box, capsys, monkeypatch) -> None:
    _soaked_and_pinned(paths, box)
    monkeypatch.setattr(decide, "is_monitor_stopped", lambda project, paths: True)
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "boxmunge recover myapp" in capsys.readouterr().err
    assert box.applied == []


@pytest.mark.parametrize("where, named", [
    ("box", "boxmunge.yml"), ("project", "manifest.yml")])
def test_approve_refuses_when_container_updates_are_off(paths, box, capsys,
                                                         where, named) -> None:
    _soaked_and_pinned(paths, box)
    (box.config if where == "box" else box.manifest)["container_updates"] = {"enabled": False}
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    err = capsys.readouterr().err
    assert "container updates are off" in err and named in err
    assert box.applied == []


def test_approve_refuses_a_project_not_deployed(paths, box, capsys) -> None:
    paths.project_manifest(NAME).unlink()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "not deployed yet" in capsys.readouterr().err


def test_approve_refuses_while_an_interrupted_update_is_left(paths, box, capsys) -> None:
    _soaked_and_pinned(paths, box)
    write_inflight(paths, InFlight(NAME, NOW - timedelta(hours=1), {
        "db": Pending(D_NEW, "cooldown", Approval(D_OLD, "deploy", NOW - timedelta(days=5)),
                      IMAGE, None, False)}))
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "boxmunge container-update myapp" in capsys.readouterr().err
    assert box.applied == []


def test_approve_refuses_a_probe_failure_and_records_nothing(paths, box, capsys) -> None:
    _soaked_and_pinned(paths, box)
    box.tags = {}
    before = read_ledger(paths, NAME)
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "probe_failed: db" in capsys.readouterr().err
    assert read_ledger(paths, NAME) == before
    assert box.applied == []


def test_approve_reports_a_failed_apply(paths, box, monkeypatch, capsys) -> None:
    _soaked_and_pinned(paths, box)
    monkeypatch.setattr(decide, "apply_digests", lambda *a, **k: {
        "status": "failed", "reason": "unhealthy: db", "applied": []})
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    assert "unhealthy: db" in capsys.readouterr().err


def test_approve_refuses_digest_drift(paths, box, monkeypatch, capsys) -> None:
    _soaked_and_pinned(paths, box)
    monkeypatch.setattr(decide, "drift_texts", lambda paths, project, ledger: (
        "db: container myapp-db-1 runs sha256:x",))
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "digest drift" in capsys.readouterr().err
    assert box.applied == []


def test_approve_takes_a_verified_digest_the_gate_would_apply(paths, box, capsys,
                                                              monkeypatch) -> None:
    """approve judges by the gate's verified pick too: a digest whose
    publisher signature checks is pending, not "still soaking", and its
    Verification is recorded."""
    from boxmunge.supply_chain.ledger import Verification
    trust = "01JDQ8V7Z3K4M5N6P7Q8R9S0TV"

    def factory(paths, target, now):
        return lambda entry, digest: Verification(digest, "Example", now, "project", trust)
    monkeypatch.setattr(decide, "signature_check", factory)
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),)))
    box.tags = {PG: D_NEW}
    _pinned(paths, "db")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, "db", "agent:claude") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]
    assert read_ledger(paths, NAME).services["db"].verified.digest == D_NEW


def _manual(box: Box) -> None:
    box.manifest = {"project": NAME,
                    "security": {"update_stance": "manual", "cooldown_hours": 24}}


def test_approve_applies_every_manual_stance_pending_digest(paths, box, capsys) -> None:
    """Under the manual update stance every registry service is held, with
    no pin: approve applies what the gate would have, and only that."""
    _manual(box)
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),)),
            cache=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),), ref=REDIS))
    box.tags = {PG: D_NEW, REDIS: D_NEW}
    assert decide.approve_locked(paths, NAME, None, "agent:claude") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]
    out = capsys.readouterr().out
    assert f"Approved {NAME}/db at {D_NEW}; it stays held (manual update stance)." in out
    assert f"cache: {D_NEW} is in cooldown until 2026-12-04T00:10:00Z" in out
    # The soaking one is not pending: manual is no way around the cooldown.
    assert decide.approve_locked(paths, NAME, "cache", "agent:claude") == 1
    assert box.applied == [({"db": D_NEW}, "approve")]


def test_unpin_under_the_manual_stance_says_it_stays_held(paths, box, capsys) -> None:
    _manual(box)
    _ledger(paths, db=_entry())
    _pinned(paths, "db")
    capsys.readouterr()
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 0
    assert "manual update stance" in capsys.readouterr().out


def test_approve_all_under_manual_skips_a_service_no_longer_declared(
        paths, box, capsys) -> None:
    """A ledger entry the project no longer declares is held by the stance
    too, but approve-all neither probes nor applies it."""
    _manual(box)
    soaked = (Seen(D_NEW, NOW - timedelta(days=2), NOW - timedelta(days=2)),)
    _ledger(paths, db=_entry(soaked), old=_entry(soaked, ref="mysql:8"))
    box.tags = {PG: D_NEW}   # mysql:8 is not answered: a probe of it would refuse
    assert decide.approve_locked(paths, NAME, None, "operator") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]
    assert [s.digest for s in read_ledger(paths, NAME).services["old"].seen] == [
        D_OLD, D_NEW]


def test_manual_stance_approve_takes_a_verified_digest(paths, box, capsys,
                                                       monkeypatch) -> None:
    """Under the manual stance a verified digest is pending at once (the
    gate's verified pick), and approve applies it."""
    from boxmunge.supply_chain.ledger import Verification

    def factory(paths, target, now):
        return lambda entry, digest: Verification(digest, "Example", now, "project",
                                                  "01JDQ8V7Z3K4M5N6P7Q8R9S0TV")
    monkeypatch.setattr(decide, "signature_check", factory)
    _manual(box)
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2), NOW - timedelta(hours=2)),)))
    box.tags = {PG: D_NEW}
    assert decide.approve_locked(paths, NAME, None, "agent:claude") == 0
    assert box.applied == [({"db": D_NEW}, "approve")]
