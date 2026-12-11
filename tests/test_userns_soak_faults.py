"""Warnings about lost services must still hold the irreversible commit."""
import json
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
    def inspect(cmd, **kwargs):
        assert cmd[:3] == ["docker", "container", "inspect"]
        return Mock(stdout=json.dumps([{"Name": name, "State": {
            "Running": True, "Restarting": False, "Paused": False}} for name in cmd[3:]]))
    monkeypatch.setattr(soak_faults, "_run", inspect)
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


@pytest.mark.parametrize("state,reason", [
    ({"Restarting": True}, "restarting"),
    ({"Health": {"Status": "unhealthy"}}, "health unhealthy"),
    ({"Health": {"Status": "starting"}}, "health starting"),
    ({"Paused": True}, "paused"),
])
def test_running_but_faulty_container_resets_the_soak(paths, soaking, monkeypatch, state, reason):
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\n"))
    monkeypatch.setattr(soak_faults, "_run", lambda *a, **kw: Mock(stdout=json.dumps([
        {"Name": "/new-db", "State": {"Running": True, "Restarting": False,
                                       "Paused": False, **state}}])))
    soak_ledger.finish_tick(paths, 0, [])
    doc = soak_ledger.read_private(paths, soak_ledger.LEDGER)
    assert any(f"pgapp/db {reason}" in fault for fault in doc["last_bad"]["what"])
    assert doc["first_tick"] == doc["last_reset"]["at"]


def test_owner_paused_project_is_exempt_but_crowdsec_is_still_required(paths, soaking, monkeypatch):
    from boxmunge.pause import write_paused_state
    write_paused_state("pgapp", paths)
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: pytest.fail("paused project should not require Docker evidence"))
    assert soak_faults.running_faults(paths, soaking) == []
    monkeypatch.setattr(soak_faults.subprocess, "run", Mock(return_value=Mock(returncode=3)))
    assert soak_faults.running_faults(paths, soaking) == ["crowdsec.service not running"]


def test_monitor_stopped_project_is_not_owner_paused(paths, soaking):
    paths.project_health_state("pgapp").write_text('{"status": "critical_stopped"}')
    assert "pgapp/db not running (was running at migration)" in soak_faults.running_faults(paths, soaking)


@pytest.mark.parametrize("response", ["{}", "[]", '[{"Name":"new-db","State":{}}]'])
def test_missing_or_invalid_inspect_evidence_is_a_fault(paths, soaking, monkeypatch, response):
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\n"))
    monkeypatch.setattr(soak_faults, "_run", lambda *a, **kw: Mock(stdout=response))
    assert any("cannot verify migration-time running services" in reason
               for reason in soak_faults.running_faults(paths, soaking))
