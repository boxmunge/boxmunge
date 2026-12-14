# SPDX-License-Identifier: Apache-2.0
"""Source plugins participate in scans and refuse unsafe image changes."""
import os
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from boxmunge.cve.exploited import ExploitedIndex, ExploitedSource
from boxmunge.cve.kev import KevCatalog
from boxmunge.cve.scanner import Finding, ScanResult, ScannerError, Severity
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from tests.test_plugin_redeploy import release, runner as runner_fixture, NEW, OLD, REQUEST

runner = runner_fixture
NOW = datetime.now(timezone.utc)
BASE = 'docker.io/library/python@sha256:' + 'f' * 64
CVE = 'CVE-2026-12345'


@pytest.fixture
def source_plugin(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    from boxmunge.plugin_store import PluginStore
    store = PluginStore(paths, owner=os.getuid())
    store.write({'dashboard': {'revision': 'before', 'grant': {}, 'all': 'observe',
                 'host': 'ui.example.com', 'uid': 62000, 'security_view': False,
                 'phase': 'active', 'release': release()}})
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: store.read())
    entry = Entry('python:3', 'docker.io/library/python',
                  Approval('sha256:' + 'f' * 64, 'deploy', NOW), None, (), None, None)
    update_ledger(paths, 'dashboard', lambda _: Ledger('dashboard', {}, {'ui': {'python:3': entry}}))
    return store


@pytest.fixture
def scanner(monkeypatch):
    from boxmunge.commands import security_scan_core as core
    calls = []
    def scan(ref, **kwargs):
        calls.append(ref)
        return ScanResult(ref, (), NOW, 'db')
    monkeypatch.setattr(core, 'scan_image', scan)
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.refresh_db', lambda: None)
    monkeypatch.setattr('boxmunge.cve.exploited.load_exploited',
                        lambda *a, **kw: ExploitedIndex({}, {}))
    return calls


def inventory(paths, **kwargs):
    from boxmunge.commands.security_scan_inputs import plugin_inventory
    return plugin_inventory(paths, 'dashboard', **kwargs)


def kev():
    return KevCatalog(frozenset(), NOW, NOW, 'test')


def test_plugin_image_and_pinned_bases_are_built_inputs(paths, source_plugin, monkeypatch):
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    targets = inventory(paths).targets
    assert {t.image_ref for t in targets} == {OLD, BASE}
    assert all(t.tier == 'built' for t in targets)


def test_running_image_is_scanned_even_when_registration_differs(paths, source_plugin, monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr('boxmunge.docker_containers.project_containers',
                        lambda _: [SimpleNamespace(image_ref=NEW)])
    assert {t.image_ref for t in inventory(paths).targets} == {OLD, NEW, BASE}


def test_candidate_inputs_exclude_current_containers(paths, source_plugin, monkeypatch):
    monkeypatch.setattr('boxmunge.docker_containers.project_containers',
                        lambda _: pytest.fail('admission must scan the selected image'))
    assert {t.image_ref for t in inventory(paths, image_id=NEW).targets} == {NEW, BASE}


def test_unapproved_base_makes_inventory_incomplete(paths, source_plugin, monkeypatch):
    from boxmunge.supply_chain.ledger import read_ledger
    ledger = read_ledger(paths, 'dashboard')
    entry = replace(ledger.bases['ui']['python:3'], approved=None)
    update_ledger(paths, 'dashboard', lambda _: replace(ledger, bases={'ui': {'python:3': entry}}))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    assert inventory(paths).unidentified


def test_fleet_includes_source_plugin_without_project_directory(paths, source_plugin):
    from boxmunge.commands.security_scan_targets import parse_scan_targets
    targets, problems, missing = parse_scan_targets([], paths)
    assert targets == ['dashboard'] and not problems and not missing
    assert parse_scan_targets(['dashboard'], paths) == (['dashboard'], (), [])


def test_fleet_dispatch_uses_plugin_inputs_and_records_results(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.cve.scan_state import read_scan_state
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan = scan_one_project(paths, 'dashboard', kev=kev(), alerts=[])
    assert scan.complete and set(scanner) == {OLD, BASE}
    assert read_scan_state(paths.project_scan_state('dashboard'))['decisions']


def exploited(monkeypatch):
    monkeypatch.setattr('boxmunge.cve.exploited.load_exploited', lambda *a, **kw:
                        ExploitedIndex({CVE: frozenset({ExploitedSource.CISA})}, {}))
    from boxmunge.commands import security_scan_core as core
    finding = Finding(CVE, Severity.CRITICAL, 'openssl', '1', None, 'test', None)
    monkeypatch.setattr(core, 'scan_image', lambda ref, **kw: ScanResult(ref, (finding,), NOW, 'db'))


def test_scan_and_alert_keeps_consent_and_names_plugin_in_health(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.cve.policy import Disposition
    from boxmunge.health_checks import plugin_scan
    exploited(monkeypatch)
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    before = source_plugin.path.read_bytes()
    alerts = []
    scan = scan_one_project(paths, 'dashboard', kev=kev(), alerts=alerts)
    assert scan.complete and scan.headline is None
    assert any(f.disposition == Disposition.STILL_RUNNING_AT_RISK for d in scan.decisions for f in d.findings)
    assert source_plugin.path.read_bytes() == before
    assert alerts and 'dashboard' in alerts[0].title and 'not quarantined' in alerts[0].body
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    health = plugin_scan.check_plugin_scan(paths)
    assert health.status == 'warn' and 'dashboard' in health.detail and CVE in health.detail


def test_admission_rescans_each_call_and_does_not_replace_active_scan_state(paths, source_plugin, scanner):
    from boxmunge.plugin_redeploy import scan_gate
    scan_gate(paths, 'dashboard', NEW)
    scan_gate(paths, 'dashboard', NEW)
    assert scanner.count(NEW) == 2 and scanner.count(BASE) == 2
    assert not paths.project_scan_state('dashboard').exists()


def test_admission_refuses_quarantinable_image(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.plugin_redeploy import scan_gate
    exploited(monkeypatch)
    with pytest.raises(RuntimeError, match=CVE):
        scan_gate(paths, 'dashboard', NEW)


def test_admission_refuses_failed_base_scan(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import security_scan_core as core
    from boxmunge.plugin_redeploy import scan_gate
    def scan(ref, **kw):
        if ref == BASE:
            raise ScannerError('Trivy failed')
        return ScanResult(ref, (), NOW, 'db')
    monkeypatch.setattr(core, 'scan_image', scan)
    with pytest.raises(RuntimeError, match='incomplete'):
        scan_gate(paths, 'dashboard', NEW)


def test_real_gate_refuses_redeploy_before_swap(runner, source_plugin, scanner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    run, backend = runner
    monkeypatch.setattr(rd, 'scan_image', scan_plugin_image)
    exploited(monkeypatch)
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'refused' and CVE in result['reason']
    assert backend.running == OLD and not run.intent_path.exists()


def test_incomplete_scan_is_visible_in_health(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import security_scan_core as core
    from boxmunge.health_checks import plugin_scan
    monkeypatch.setattr(core, 'scan_image', lambda *a, **kw: (_ for _ in ()).throw(ScannerError('broken')))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan = core.scan_one_project(paths, 'dashboard', kev=kev(), alerts=[])
    assert not scan.complete
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    assert 'incomplete' in plugin_scan.check_plugin_scan(paths).detail


def test_scanner_flag_cannot_bypass_admission(monkeypatch):
    from boxmunge import plugin_redeploy as rd
    monkeypatch.setattr(rd, 'SCAN_IMPLEMENTED', False)
    monkeypatch.setattr(rd, 'scan_image', lambda *a: (_ for _ in ()).throw(RuntimeError('blocked')))
    with pytest.raises(RuntimeError, match='blocked'):
        rd.scan_gate(None, 'dashboard', NEW)


def test_fleet_plugin_findings_alert_and_exit_2_without_project_enforcement(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import security_actions as fleet
    exploited(monkeypatch)
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    sent = []
    monkeypatch.setattr(fleet, 'send_alerts', lambda alerts, _: sent.extend(alerts))
    run = fleet.FleetRun()
    fleet._scan_each(paths, ['dashboard'], kev=kev(), run=run)
    assert sent and 'dashboard' in sent[0].title
    seen = []
    from boxmunge.commands.security_fleet_enforce import PhaseTwo
    monkeypatch.setattr(fleet, 'apply_new_quarantines', lambda p, scans: seen.append(scans) or PhaseTwo())
    fleet._enforce_fleet(paths, run)
    assert seen == [{}] and fleet._exit_code(paths, run) == 2


def test_failed_scan_does_not_block_other_plugin_in_fleet(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import security_actions as fleet
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    entries = source_plugin.entries()
    entries['another'] = {**entries['dashboard'], 'uid': 62001, 'host': 'another.example.com'}
    source_plugin.write(entries)
    update_ledger(paths, 'another', lambda _: Ledger('another', {}, {'ui': {}}))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers',
                        lambda name: (_ for _ in ()).throw(ProjectScanError('broken plugin'))
                        if name == 'dashboard' else [])
    run = fleet.FleetRun()
    fleet._scan_each(paths, ['dashboard', 'another'], kev=kev(), run=run)
    assert 'dashboard' in run.problems and run.scans['another'].complete


def test_real_gate_rejects_unsafe_previous_image_on_rollback(runner, source_plugin, scanner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands import security_scan_core as core
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    run, backend = runner
    monkeypatch.setattr(rd, 'scan_image', scan_plugin_image)
    assert run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())['status'] == 'deployed'
    monkeypatch.setattr('boxmunge.cve.exploited.load_exploited', lambda *a, **kw:
                        ExploitedIndex({CVE: frozenset({ExploitedSource.CISA})}, {}))
    finding = Finding(CVE, Severity.CRITICAL, 'openssl', '1', None, 'test', None)
    monkeypatch.setattr(core, 'scan_image', lambda ref, **kw:
                        ScanResult(ref, (finding,) if ref == OLD else (), NOW, 'db'))
    result = run.run_request({**REQUEST, 'action': 'rollback'}, os.getuid())
    assert result['status'] == 'refused' and CVE in result['reason']
    assert backend.running == NEW


def test_stale_clear_scan_is_visible_in_health(paths, source_plugin, scanner, monkeypatch):
    from datetime import timedelta
    from boxmunge.cve.scan_state import write_scan_state
    from boxmunge.health_checks import plugin_scan
    write_scan_state(paths.project_scan_state('dashboard'), decisions=(), scanned_at=NOW - timedelta(days=4))
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    assert 'stale' in plugin_scan.check_plugin_scan(paths).detail
