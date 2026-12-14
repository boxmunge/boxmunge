"""Warnings about lost services must still hold the irreversible commit."""
import json
import subprocess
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
    monkeypatch.setattr(soak_faults.subprocess, "run",
                        Mock(return_value=Mock(returncode=0, stdout="enabled\n", stderr="")))
    monkeypatch.setattr(compose_inventory, "running_inventory", lambda: compose_inventory.parse(""))
    paths.project_dir("pgapp").mkdir()
    monkeypatch.setattr(soak_faults, "resolve_deployed_config",
                        lambda *args, **kwargs: {"services": {"db": {}}})
    def inspect(cmd, **kwargs):
        assert cmd[:3] == ["docker", "container", "inspect"]
        return Mock(stdout=json.dumps([{"Name": name, "State": {
            "Running": True, "Restarting": False, "Paused": False}} for name in cmd[3:]]))
    monkeypatch.setattr(soak_faults, "_run", inspect)
    return j


@pytest.mark.parametrize("services", [{}, {"renamed-db": {}}])
def test_service_dropped_or_renamed_by_redeploy_is_exempt(paths, soaking, monkeypatch, services):
    paths.project_compose_override("pgapp").touch()
    def resolve(project_dir, files, project, *, all_profiles):
        assert project_dir == paths.project_dir("pgapp")
        assert files == ["compose.yml", "compose.boxmunge.yml"]
        assert project == "pgapp" and all_profiles
        return {"services": services}
    monkeypatch.setattr(soak_faults, "resolve_deployed_config", resolve)
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: pytest.fail("removed services need no running evidence"))
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"] is None


def test_removed_project_is_exempt(paths, soaking, monkeypatch):
    paths.project_dir("pgapp").rmdir()
    monkeypatch.setattr(soak_faults, "resolve_deployed_config",
                        lambda *a, **kw: pytest.fail("removed projects have no Compose model"))
    assert soak_faults.running_faults(paths, soaking) == []


def test_unreadable_current_model_is_a_fault(paths, soaking, monkeypatch):
    def fail(*args, **kwargs):
        raise soak_faults.ComposeResolveError("cannot resolve deployed compose")
    monkeypatch.setattr(soak_faults, "resolve_deployed_config", fail)
    assert any("cannot resolve deployed compose" in reason
               for reason in soak_faults.running_faults(paths, soaking))


def test_stopped_migration_service_is_a_bad_tick_even_without_health_errors(paths, soaking):
    soak_ledger.finish_tick(paths, 0, [])
    doc = soak_ledger.read_private(paths, soak_ledger.LEDGER)
    assert doc["last_bad"]["what"] == ["pgapp/db not running (was running at migration)"]
    assert load_journal(paths).inventory == soaking.inventory


@pytest.mark.parametrize("service", [{"profiles": ["optional"]}, {"deploy": {"replicas": 0}}])
def test_still_defined_service_is_required_even_if_not_started_by_up(paths, soaking, monkeypatch, service):
    def resolve(project_dir, files, project, *, all_profiles):
        assert files == ["compose.yml"] and all_profiles
        return {"services": {"db": service}}
    monkeypatch.setattr(soak_faults, "resolve_deployed_config", resolve)
    assert soak_faults.running_faults(paths, soaking) == [
        "pgapp/db not running (was running at migration)"]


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


def test_installer_gate_sources_do_not_add_a_required_soak_service(paths, soaking, monkeypatch):
    gate = paths.root / "gate"
    gate.mkdir()
    (gate / "compose.yml").write_text("services:\n  gate: {}\n")
    # No projects were running when this box migrated.
    soaking.inventory["containers"] = []
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: pytest.fail("Installer files are not a running-service baseline"))
    assert soak_faults.running_faults(paths, soaking) == []


def test_recreated_service_is_identified_by_compose_labels(paths, soaking, monkeypatch):
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse(
                            "new-db\tpgapp\tdb\tFalse\tabc123\t1\t/opt/boxmunge/projects/pgapp\n"))
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"] is None


def test_losing_one_running_replica_is_a_fault(paths, soaking, monkeypatch):
    soaking.inventory["containers"].append({**soaking.inventory["containers"][0],
                                          "id": "other-id", "name": "old-db-2"})
    save_journal(paths, soaking)
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\tabc123\t1\t/opt/boxmunge/projects/pgapp\n"))
    soak_ledger.finish_tick(paths, 0, [])
    bad = soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"]
    assert any("pgapp/db" in reason and "1 of 2 containers running" in reason for reason in bad)


@pytest.mark.parametrize("state", ["enabled", "enabled-runtime"])
@pytest.mark.parametrize("active_exit", [0, 3])
def test_enabled_crowdsec_is_required(paths, soaking, monkeypatch, state, active_exit):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    monkeypatch.setattr(autocommit, "fresh_health", lambda paths: [])  # health WARN is not ERR
    run = Mock(side_effect=[Mock(returncode=0, stdout=f"{state}\n", stderr=""),
                            Mock(returncode=active_exit, stderr="")])
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    bad = soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]
    if active_exit:
        assert bad["what"] == ["crowdsec.service not running"]
    else:
        assert bad is None
    assert run.call_count == 2
    assert run.call_args_list[0].args[0] == ["systemctl", "is-enabled", "crowdsec.service"]
    assert run.call_args.args[0] == ["systemctl", "is-active", "--quiet", "crowdsec.service"]


@pytest.mark.parametrize("state", ["disabled", "masked"])
@pytest.mark.parametrize("suffix", ["\n", "\nenabled\n"])
def test_owner_disabled_crowdsec_is_not_required(paths, soaking, monkeypatch, state, suffix):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    run = Mock(return_value=Mock(returncode=1, stdout=state + suffix, stderr=""))
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"] is None
    run.assert_called_once_with(["systemctl", "is-enabled", "crowdsec.service"],
                                capture_output=True, text=True, check=False, timeout=10)


@pytest.mark.parametrize("operation", ["is-enabled", "is-active"])
@pytest.mark.parametrize("error", [
    subprocess.TimeoutExpired("systemctl", 10),
    OSError("cannot execute systemctl"),
    subprocess.CalledProcessError(1, "systemctl"),
])
def test_crowdsec_query_failure_records_a_fault(paths, soaking, monkeypatch, operation, error):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    def query(cmd, **kwargs):
        if cmd[1] == operation:
            raise error
        return Mock(returncode=0, stdout="enabled\n", stderr="")
    run = Mock(side_effect=query)
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"] == [
        f"cannot verify crowdsec.service state: {error}"]
    assert run.call_args.args[0][1] == operation


@pytest.mark.parametrize("state,returncode", [
    ("static", 0), ("indirect", 0), ("generated", 0), ("alias", 0),
    ("linked", 1), ("linked-runtime", 1), ("transient", 0), ("bad", 1),
    ("masked-runtime", 1), ("unknown", 1), ("surprise", 0), ("", 0), ("", 1),
    ("not-found", 4), ("", 4),
    ("enabled", 1), ("enabled-runtime", 1), ("disabled", 0), ("masked", 0),
    ("enabled", 3), ("disabled", -15),
])
def test_unexpected_crowdsec_state_or_exit_is_a_fault(
        paths, soaking, monkeypatch, state, returncode):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    run = Mock(return_value=Mock(returncode=returncode, stdout=state, stderr=""))
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"] == [
        "cannot determine whether crowdsec.service is enabled: "
        f"systemctl is-enabled returned state {state!r} (exit {returncode}): "]
    assert run.call_count == 1


@pytest.mark.parametrize("state,returncode", [
    ("enabled", 0), ("enabled-runtime", 0), ("disabled", 1), ("masked", 1),
    ("not-found", 4), ("", 1),
])
def test_crowdsec_enabled_query_diagnostic_is_a_fault(
        paths, soaking, monkeypatch, state, returncode):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    stderr = "Failed to query unit: diagnostic"
    run = Mock(return_value=Mock(returncode=returncode, stdout=state + "\n", stderr=stderr))
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"] == [
        "cannot determine whether crowdsec.service is enabled: "
        f"systemctl is-enabled returned state {state!r} (exit {returncode}): {stderr}"]
    assert run.call_count == 1


@pytest.mark.parametrize("returncode,stderr", [
    (0, "Failed to connect to bus"), (3, "Failed to query unit"),
    (1, ""), (2, ""), (4, "Unit not found"), (-15, ""),
])
def test_failed_crowdsec_active_query_records_the_error(
        paths, soaking, monkeypatch, returncode, stderr):
    soaking.inventory["containers"] = []
    save_journal(paths, soaking)
    run = Mock(side_effect=[Mock(returncode=0, stdout="enabled\n", stderr=""),
                            Mock(returncode=returncode, stderr=stderr)])
    monkeypatch.setattr(soak_faults.subprocess, "run", run)
    soak_ledger.finish_tick(paths, 0, [])
    assert soak_ledger.read_private(paths, soak_ledger.LEDGER)["last_bad"]["what"] == [
        "cannot verify crowdsec.service state: "
        f"systemctl is-active exited {returncode}: {stderr}"]
    assert run.call_count == 2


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
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\tabc123\t1\t/opt/boxmunge/projects/pgapp\n"))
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
    monkeypatch.setattr(soak_faults.subprocess, "run",
                        Mock(side_effect=[Mock(returncode=0, stdout="enabled\n", stderr=""),
                                          Mock(returncode=3, stderr="")]))
    assert soak_faults.running_faults(paths, soaking) == ["crowdsec.service not running"]


def test_monitor_stopped_project_is_not_owner_paused(paths, soaking):
    paths.project_health_state("pgapp").write_text('{"status": "critical_stopped"}')
    assert "pgapp/db not running (was running at migration)" in soak_faults.running_faults(paths, soaking)


@pytest.mark.parametrize("response", ["{}", "[]", '[{"Name":"new-db","State":{}}]'])
def test_missing_or_invalid_inspect_evidence_is_a_fault(paths, soaking, monkeypatch, response):
    monkeypatch.setattr(compose_inventory, "running_inventory",
                        lambda: compose_inventory.parse("new-db\tpgapp\tdb\tFalse\tabc123\t1\t/opt/boxmunge/projects/pgapp\n"))
    monkeypatch.setattr(soak_faults, "_run", lambda *a, **kw: Mock(stdout=response))
    assert any("cannot verify migration-time running services" in reason
               for reason in soak_faults.running_faults(paths, soaking))
