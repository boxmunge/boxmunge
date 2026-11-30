# SPDX-License-Identifier: Apache-2.0
"""The decision cores: pin, unpin and approve (supply_chain.decide)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import boxmunge.supply_chain.decide as decide
from boxmunge.container_update_targets import UpdateTarget
from boxmunge.supply_chain.decisions import pinned_services, read_decisions
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger

NAME = "myapp"
NOW = datetime(2026, 12, 3, 3, 10, tzinfo=timezone.utc)
D_OLD, D_NEW, D_NEWER = ("sha256:" + c * 64 for c in "abc")
IMAGE = "sha256:" + "f" * 64


def _entry(seen: tuple[Seen, ...] = (), how: str = "deploy") -> Entry:
    t0 = NOW - timedelta(days=5)
    return Entry(ref="postgres:16-alpine", repository="docker.io/library/postgres",
                 approved=Approval(D_OLD, how, t0), image_id=IMAGE,
                 seen=(Seen(D_OLD, t0), *seen), last_failed=None, verified=None)


def _ledger(paths, **services: Entry) -> None:
    update_ledger(paths, NAME, lambda _: Ledger(NAME, services, {}))


@pytest.fixture
def box(paths, monkeypatch):
    """A project whose target, drift check and clock the cores see; every
    apply recorded instead of run."""
    applied: list[tuple[dict, str]] = []
    target = UpdateTarget(name=NAME, project_dir=paths.project_dir(NAME),
                          compose_files=["compose.yml", "compose.boxmunge.yml"],
                          strategy="rollback_to_previous", has_backup=False,
                          cooldown_hours=24)
    monkeypatch.setattr(decide, "_target", lambda paths, project: target)
    monkeypatch.setattr(decide, "_drift", lambda paths, project, ledger: ())
    monkeypatch.setattr(decide, "_now", lambda: NOW)

    def apply(paths, tgt, digests, how):
        assert tgt is target
        applied.append((dict(digests), how))
        return {"status": "succeeded", "reason": None, "applied": sorted(digests)}
    monkeypatch.setattr(decide, "apply_digests", apply)
    return applied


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


def test_unpin_returns_service_to_cooldown(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    capsys.readouterr()
    assert decide.unpin_locked(paths, NAME, "db", "agent:claude") == 0
    assert pinned_services(paths, NAME) == frozenset()
    assert read_decisions(paths, NAME) == ()
    assert "24h cooldown" in capsys.readouterr().out
    assert decide.unpin_locked(paths, NAME, "db", "operator") == 1
    assert "db is not pinned" in capsys.readouterr().err


def test_approve_applies_pending_and_records_how_approve(paths, box, capsys) -> None:
    # D_NEW soaked (seen 2 days ago); D_NEWER is newer and soaked too: the newest wins.
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2)),
                              Seen(D_NEWER, NOW - timedelta(hours=30)))),
            cache=_entry((Seen(D_NEW, NOW - timedelta(days=2)),)))
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    decide.pin_locked(paths, NAME, "cache", "hold", "operator")
    assert decide.approve_locked(paths, NAME, None, "agent:claude") == 0
    assert box == [({"db": D_NEWER, "cache": D_NEW}, "approve")]
    # Naming one applies only that one; the pin stays.
    assert decide.approve_locked(paths, NAME, "cache", "operator") == 0
    assert box[-1] == ({"cache": D_NEW}, "approve")
    assert pinned_services(paths, NAME) == {"db", "cache"}


def test_approve_never_skips_the_cooldown_for_a_pinned_service(paths, box, capsys) -> None:
    """Pin then approve is no way around the cooldown: a digest still
    soaking is not pending."""
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2)),)))
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, "db", "agent:claude") == 1
    err = capsys.readouterr().err
    assert "in cooldown until 2026-12-04T00:10:00Z" in err
    assert box == []


def test_approve_refuses_a_soaking_auto_service_and_names_skip_cooldown(
        paths, box, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(hours=2)),)))
    assert decide.approve_locked(paths, NAME, "db", "agent:claude") == 1
    assert capsys.readouterr().err.strip() == (
        "ERROR: db is not pinned: it is in cooldown until 2026-12-04T00:10:00Z and "
        "container-update applies it then. The operator can apply it now with: "
        "boxmunge supply-chain skip-cooldown myapp db --reason ...")
    assert box == []


def test_approve_with_nothing_pending_says_so_exit_1(paths, box, capsys) -> None:
    _ledger(paths, db=_entry())
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    capsys.readouterr()
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "nothing to approve" in capsys.readouterr().err
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    assert "nothing to approve" in capsys.readouterr().err
    assert box == []


def test_approve_reports_a_failed_apply(paths, box, monkeypatch, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2)),)))
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    monkeypatch.setattr(decide, "apply_digests", lambda *a, **k: {
        "status": "failed", "reason": "unhealthy: db", "applied": []})
    assert decide.approve_locked(paths, NAME, "db", "operator") == 1
    assert "unhealthy: db" in capsys.readouterr().err


def test_approve_refuses_digest_drift(paths, box, monkeypatch, capsys) -> None:
    _ledger(paths, db=_entry((Seen(D_NEW, NOW - timedelta(days=2)),)))
    decide.pin_locked(paths, NAME, "db", "hold", "operator")
    monkeypatch.setattr(decide, "_drift", lambda paths, project, ledger: (
        "db: container myapp-db-1 runs sha256:x",))
    assert decide.approve_locked(paths, NAME, None, "operator") == 1
    assert "digest drift" in capsys.readouterr().err
    assert box == []
