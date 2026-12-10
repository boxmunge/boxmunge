"""Acknowledgement records are private, short lived, and consumed before any downtime."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.userns import offsite_ack as ack
from boxmunge.userns.journal import FORWARD, Journal, JournalError, load_journal, save_journal
from boxmunge.userns.switch import MigrationError

S = 1048576


@pytest.fixture
def accepted(paths, monkeypatch):
    paths.config_file.write_text("hostname: h\n")
    paths.audit_log.touch()
    monkeypatch.setattr(ack, "_require_supervisor", lambda how: None)
    events = []
    monkeypatch.setattr(ack, "log_operation", lambda *a, **kw: events.append((a, kw)))
    return paths, events


@pytest.mark.parametrize("how", ["typed", "flag"])
def test_acceptance_writes_all_records_and_consumes_the_private_file(accepted, how):
    paths, events = accepted
    assert ack.requires_ack(paths)
    doc = ack.record_ack(paths, how=how, by="supervisor", target="0.13.0")
    path = paths.upgrade_root / ack.ACK_FILE
    assert json.loads(path.read_text()) == doc
    assert path.stat().st_mode & 0o777 == 0o600
    assert paths.upgrade_root.stat().st_mode & 0o777 == 0o700
    record = json.loads(paths.audit_log.read_text())
    assert record["action"] == "userns.offsite_ack" and record["outcome"] == "accepted"
    assert record["params"] == {"how": how, "by": "supervisor", "target": "0.13.0"}
    assert events[0][1]["detail"] == record["params"]
    j = Journal(FORWARD, "started", S, items={"upgrade-step": "0.13.0"})
    ack.consume_ack(paths, j, lambda: save_journal(paths, j))
    assert load_journal(paths).items["offsite-ack"] == (
        f"{doc['accepted_at']} by=supervisor how={how}")
    assert not path.exists()
    # A crash after the journal save no longer needs the consumed file.
    ack.consume_ack(paths, j, lambda: pytest.fail("saved again"))


def test_no_accepted_record_means_no_ack_file(accepted, monkeypatch):
    paths, _ = accepted
    from boxmunge.api.audit import AuditError
    paths.audit_log.unlink()
    with pytest.raises(AuditError, match="missing"):
        ack.record_ack(paths, how="typed", by="deploy", target="manual")
    assert not (paths.upgrade_root / ack.ACK_FILE).exists()


@pytest.mark.parametrize("what", ["expired", "future", "target", "malformed", "mode", "symlink"])
def test_untrusted_or_stale_ack_is_refused_before_journalling(accepted, what, tmp_path):
    paths, _ = accepted
    doc = ack.record_ack(paths, how="typed", by="deploy", target="manual")
    path = paths.upgrade_root / ack.ACK_FILE
    if what in ("expired", "future"):
        hours = -25 if what == "expired" else 1
        doc["accepted_at"] = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
    if what == "target":
        doc["target"] = "0.13.0"
    if what == "malformed":
        doc = {"version": 1}
    path.write_text(json.dumps(doc))
    if what == "mode":
        path.chmod(0o640)
    if what == "symlink":
        other = tmp_path / "other"
        path.rename(other)
        path.symlink_to(other)
    with pytest.raises((MigrationError, JournalError)):
        ack.consume_ack(paths, Journal(FORWARD, "started", S),
                        lambda: pytest.fail("saved an invalid acknowledgement"))


def test_remote_configuration_and_remapped_journals_need_no_ack(accepted):
    paths, _ = accepted
    for phase in ("applied", "committed"):
        save_journal(paths, Journal(FORWARD, phase, S))
        assert not ack.requires_ack(paths)
    paths.userns_journal.unlink()
    paths.config_file.write_text("hostname: h\nbackup_remote: remote:box\n")
    assert not ack.requires_ack(paths)
    ack.consume_ack(paths, Journal(FORWARD, "started", S), lambda: pytest.fail("saved"))


def test_only_root_supervisors_can_use_flag(monkeypatch):
    monkeypatch.setattr(ack.os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "deploy")
    with pytest.raises(MigrationError, match="root supervisor"):
        ack._require_supervisor("flag")
    ack._require_supervisor("typed")
    monkeypatch.delenv("SUDO_USER")
    ack._require_supervisor("flag")
    monkeypatch.setattr(ack.os, "geteuid", lambda: 1000)
    with pytest.raises(MigrationError, match="root supervisor"):
        ack._require_supervisor("typed")


def test_ack_refusal_leaves_workers_and_backups_untouched(paths, monkeypatch):
    from boxmunge.userns import engine
    from boxmunge.userns.inventory import Inventory
    paths.config_file.write_text("hostname: h\n")
    monkeypatch.setattr(engine.project_builder, "remove_all_workers",
                        lambda: pytest.fail("removed workers without acknowledgement"))
    monkeypatch.setattr(engine, "_backups", lambda *a: pytest.fail("backed up"))
    with pytest.raises(MigrationError, match="--accept-no-offsite-backup"):
        engine._prepare(paths, Journal(FORWARD, "started", S),
                        Inventory("overlay2", "", "/var/lib/docker", "29.9.0"),
                        lambda: pytest.fail("saved"))


def test_consumed_ack_on_a_crashed_migration_does_not_prompt_again(accepted):
    paths, _ = accepted
    save_journal(paths, Journal(FORWARD, "switched", S,
                               items={"offsite-ack": "2026-12-10 by=root how=typed"}))
    assert not ack.requires_ack(paths)
