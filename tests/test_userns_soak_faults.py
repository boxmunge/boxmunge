"""Warnings about lost services must still hold the irreversible commit."""
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from boxmunge import compose_inventory
from boxmunge.userns import autocommit, soak_faults, soak_ledger
from boxmunge.userns.inventory import ContainerEntry, Inventory
from boxmunge.userns.journal import FORWARD, Journal, load_journal, save_journal


@pytest.fixture
def soaking(paths, monkeypatch):
    inv = Inventory("overlay2", "", "/var/lib/docker", "29.0", projects=["pgapp"])
    inv.containers = [ContainerEntry(
        "old-db-id", "old-db", "pgapp", "db", "sha256:old", True,
        False, "", "", "", "")]
    j = Journal(FORWARD, "applied", 1048576, inventory=inv.to_json(),
                applied_at=datetime.now(timezone.utc).isoformat())
    save_journal(paths, j)
    monkeypatch.setattr(autocommit, "fresh_health", lambda paths: [])
    monkeypatch.setattr(soak_faults.subprocess, "run", Mock(return_value=Mock(returncode=0)))
    monkeypatch.setattr(compose_inventory, "running_inventory", lambda: compose_inventory.parse(""))
    return j


def test_stopped_migration_service_is_a_bad_tick_even_without_health_errors(paths, soaking):
    soak_ledger.finish_tick(paths, 0, [])
    doc = soak_ledger.read_private(paths, soak_ledger.LEDGER)
    assert doc["last_bad"]["what"] == ["pgapp/db not running (was running at migration)"]
    assert load_journal(paths).inventory == soaking.inventory


def test_warning_project_status_still_records_a_stopped_service(paths, soaking, monkeypatch):
    from boxmunge.commands import check_all
    monkeypatch.setattr(check_all, "running_as_root", lambda: True)
    # A stopped project's smoke yields WARN, so check-all passes no project
    # errors to finish_tick. Running-service faults must be checked anyway.
    assert check_all._finish_tick(paths, False, 1, []) == 1
    bad = soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"]
    assert "pgapp/db not running (was running at migration)" in bad


def test_service_stopped_before_migration_is_not_a_fault(paths, soaking):
    soaking.inventory["containers"][0]["running"] = False
    save_journal(paths, soaking)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"] is None


def test_recreated_service_is_identified_by_compose_labels(paths, soaking, monkeypatch):
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\n"))
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"] is None


def test_losing_one_running_replica_is_a_fault(paths, soaking, monkeypatch):
    soaking.inventory["containers"].append({**soaking.inventory["containers"][0],
                                          "id": "other-id", "name": "old-db-2"})
    save_journal(paths, soaking)
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\n"))
    soak_ledger.finish_tick(paths, 0, [])
    bad = soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"]
    assert any("pgapp/db" in reason and "1 of 2 containers running" in reason for reason in bad)


def test_stopped_crowdsec_marks_a_bad_tick_despite_warning_only_health(paths, soaking, monkeypatch):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    monkeypatch.setattr(autocommit, "fresh_health", lambda paths: [])  # health WARN is not ERR
    run = Mock(return_value=Mock(returncode=3))
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"] == [
        "crowdsec.service not running"]
    assert run.call_args.args[0] == ["systemctl", "is-active", "--quiet", "crowdsec.service"]


def test_missing_baseline_cannot_become_a_clean_tick(paths, soaking):
    soaking.inventory = {}
    save_journal(paths, soaking)
    soak_ledger.finish_tick(paths, 0, [])
    bad = soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"]
    assert any("cannot verify migration-time running services" in reason for reason in bad)
