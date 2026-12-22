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
    from boxmunge.plugin_admission import admit
    admit(paths, 'dashboard', OLD)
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
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.refresh_db', lambda **kw: None)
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
    assert 'plugin-deploy dashboard' in alerts[0].body
    assert 'sudo boxmunge-server plugin remove dashboard' in alerts[0].body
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


@pytest.mark.parametrize('admission', [False, True])
def test_plugin_never_reads_planted_project_suppression(paths, source_plugin, scanner, monkeypatch, admission):
    from datetime import timedelta
    from boxmunge.cve import suppressions
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.plugin_redeploy import scan_gate
    exploited(monkeypatch)
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    planted = paths.project_dir('dashboard') / 'security/suppressions.yml'
    planted.parent.mkdir(parents=True)
    planted.write_text(f'suppressions:\n  - cve: {CVE}\n'
                       f'    until: {(NOW + timedelta(days=30)).date()}\n'
                       f'    added: {NOW.date()}\n    reason: accepted\n    reviewed_by: operator\n')
    read = suppressions.read_text_nofollow_or_none
    def trusted_only(path):
        assert path != planted, 'plugin scans must never read project suppressions'
        return read(path)
    monkeypatch.setattr(suppressions, 'read_text_nofollow_or_none', trusted_only)
    if admission:
        with pytest.raises(RuntimeError, match=CVE):
            scan_gate(paths, 'dashboard', NEW)
    else:
        alerts = []
        scan = scan_one_project(paths, 'dashboard', kev=kev(), alerts=alerts)
        assert scan.complete and alerts and CVE in alerts[0].body
        assert all(f.disposition.value == 'still_running_at_risk'
                   for d in scan.decisions for f in d.findings)


def test_plugin_scan_loads_host_suppressions(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.cve import suppressions
    from boxmunge.plugin_redeploy import scan_gate
    calls = []
    load = suppressions.load_suppressions
    def record(path, **kwargs):
        calls.append((path, kwargs))
        return load(path, **kwargs)
    monkeypatch.setattr(suppressions, 'load_suppressions', record)
    monkeypatch.setattr('boxmunge.commands.security_scan_inputs.load_suppressions', record)
    scan_gate(paths, 'dashboard', NEW)
    assert calls == [(paths.host_suppressions, {'scope': 'host'})]


@pytest.mark.parametrize('failure', ['image', 'refresh', 'scanner'])
def test_restore_previous_on_incomplete_scan_alerts(runner, source_plugin, scanner, monkeypatch, failure):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands import quarantine_gate as gate, security_scan_core as core
    from boxmunge.cve.scanner import TrivyNotInstalledError
    run, backend = runner
    backend.fail = True
    monkeypatch.setattr(rd, 'scan_image', gate.scan_plugin_image)
    healthy_scan = core.scan_image
    def scan(ref, **kwargs):
        if ref == OLD:
            raise ScannerError('scanner database unavailable')
        return healthy_scan(ref, **kwargs)
    monkeypatch.setattr(core, 'scan_image', scan)
    redeploy = backend.redeploy
    def start(name, entry, entries):
        if entry['release']['image_id'] == NEW and failure != 'image':
            error = ScannerError('database refresh unavailable') if failure == 'refresh' else TrivyNotInstalledError('Trivy missing')
            monkeypatch.setattr(gate, 'refresh_db', lambda **kw: (_ for _ in ()).throw(error))
        return redeploy(name, entry, entries)
    backend.redeploy = start
    alerts = []
    monkeypatch.setattr('boxmunge.notify.notify', lambda *a, **kw: alerts.append((a, kw)) or True)
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'rolled_back', result
    assert backend.running == OLD and not backend.held
    assert run.store.entries()['dashboard']['phase'] == 'active'
    assert len(alerts) == 1 and 'dashboard' in str(alerts[0])
    assert ('unavailable' if failure != 'scanner' else 'Trivy missing') in str(alerts[0])
    assert 'incomplete' in result['reason']


@pytest.mark.parametrize('incomplete_base', [False, True])
def test_restore_refuses_definite_quarantine_even_if_incomplete(runner, source_plugin, scanner, monkeypatch, incomplete_base):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands import quarantine_gate as gate, security_scan_core as core
    run, backend = runner
    backend.fail = True
    monkeypatch.setattr(rd, 'scan_image', gate.scan_plugin_image)
    exploited(monkeypatch)
    finding = Finding(CVE, Severity.CRITICAL, 'openssl', '1', None, 'test', None)
    def scan(ref, **kwargs):
        if incomplete_base and backend.running == NEW and ref == BASE:
            raise ScannerError('base scan unavailable')
        return ScanResult(ref, (finding,) if ref == OLD else (), NOW, 'db')
    monkeypatch.setattr(core, 'scan_image', scan)
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'failed' and CVE in result['reason'], result
    assert backend.held and backend.running is None


@pytest.mark.parametrize('failure', ['image', 'refresh'])
def test_candidate_incomplete_remains_strict(runner, source_plugin, scanner, monkeypatch, failure):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands import quarantine_gate as gate, security_scan_core as core
    run, backend = runner
    monkeypatch.setattr(rd, 'scan_image', gate.scan_plugin_image)
    monkeypatch.setattr(core if failure == 'image' else gate,
                        'scan_image' if failure == 'image' else 'refresh_db',
                        lambda *a, **kw: (_ for _ in ()).throw(ScannerError('unavailable')))
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'refused' and backend.running == OLD
    assert not run.intent_path.exists()


def test_fresh_clear_plugin_scan_health_is_ok(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.health_checks import plugin_scan
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan_one_project(paths, 'dashboard', kev=kev(), alerts=[])
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    health = plugin_scan.check_plugin_scan(paths)
    assert health.status == 'ok' and 'last scan clear' in health.detail


@pytest.mark.parametrize('root', [False, True])
def test_after_scan_skips_plugin_queue(paths, source_plugin, monkeypatch, root):
    from boxmunge.commands import autofix_queue_cmd as queue, autofix_urgent as urgent
    monkeypatch.setattr(queue, '_is_root', lambda: root)
    for module in (queue, urgent):
        monkeypatch.setattr(module, 'queued_projects', lambda _: ['dashboard', 'shop'])
        monkeypatch.setattr(module, 'journaled_projects', lambda _: ['dashboard'])
    processed = []
    monkeypatch.setattr(urgent, '_process', lambda p, name, now: processed.append(name))
    if root:
        monkeypatch.setattr(queue, 'start_autofix_unit', lambda p: processed.extend(sorted(queue._pending(p))))
    assert queue.after_scan(paths, only=['dashboard', 'shop']) == []
    assert processed == ['shop']


def test_urgent_queue_skips_plugin_journals(paths, source_plugin, monkeypatch):
    from boxmunge.commands import autofix_urgent as urgent
    monkeypatch.setattr(urgent, 'queued_projects', lambda _: [])
    monkeypatch.setattr(urgent, 'journaled_projects', lambda _: ['dashboard'])
    monkeypatch.setattr(urgent, '_process', lambda *a: pytest.fail('plugin must not enter project recovery'))
    assert urgent.run_urgent_queue(paths, NOW) == []


def test_held_for_patch_skips_plugins(paths, source_plugin, monkeypatch):
    from boxmunge.commands import autofix_urgent_scan as urgent
    calls = []
    monkeypatch.setattr(urgent, 'read_queue_entry', lambda p, name: calls.append(name))
    assert urgent.held_for_patch(paths, ['dashboard', 'shop']) == []
    assert calls == ['shop']


def test_prepare_urgent_skips_plugins(paths, source_plugin, monkeypatch):
    from boxmunge.commands import autofix_urgent_scan as urgent
    monkeypatch.setattr(urgent, 'forget', lambda *a: pytest.fail('plugin must not enter project state'))
    assert urgent.prepare_urgent(paths, 'dashboard', None, (), now=NOW, alerts=[]) == urgent.NOTHING_URGENT


def test_queue_urgent_never_writes_plugin_state(paths, source_plugin):
    from boxmunge.commands.autofix_urgent_scan import queue_urgent
    from boxmunge.cve.autofix_record import QueuedFinding, read_queue_entry
    queue_urgent(paths, 'dashboard', downtime=False, now=NOW,
                 keys=[QueuedFinding(CVE, 'openssl', OLD)], existing=None)
    assert read_queue_entry(paths, 'dashboard') is None


def test_nightly_autofix_skips_plugin_before_project_checks(paths, source_plugin, monkeypatch):
    from boxmunge.commands import autofix_nightly as nightly
    monkeypatch.setattr(nightly, 'is_blocked', lambda *a: pytest.fail('plugin must not enter project checks'))
    assert nightly.run_nightly_autofix(paths, 'dashboard', until=NOW) is None


def test_autofix_core_refuses_plugin(paths, source_plugin):
    from boxmunge.cve.autofix_run import autofix_project_locked
    outcome = autofix_project_locked(paths, 'dashboard', (), trigger='urgent',
                                    deadline=NOW, quarantined_for_patch=False)
    assert not outcome.ok and 'plugin-deploy' in outcome.reason


@pytest.mark.parametrize('error', ['missing', 'timeout', 'failed'])
def test_real_refresh_failure_refuses_candidate(paths, source_plugin, scanner, monkeypatch, error):
    import subprocess
    from boxmunge.cve import scanner as trivy
    from boxmunge.commands import quarantine_gate as gate
    failure = {'missing': FileNotFoundError('trivy'),
               'timeout': subprocess.TimeoutExpired('trivy', 120),
               'failed': subprocess.CalledProcessError(1, 'trivy', stderr='database unavailable')}[error]
    monkeypatch.setattr(gate, 'refresh_db', trivy.refresh_db)
    monkeypatch.setattr(trivy.subprocess, 'run', lambda *a, **kw: (_ for _ in ()).throw(failure))
    with pytest.raises(RuntimeError, match='incomplete'):
        gate.scan_plugin_image(paths, 'dashboard', NEW)


def test_refusal_names_the_base_carrying_each_finding(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import quarantine_gate as gate, security_scan_core as core
    from boxmunge.cve.scanner import ScanResult
    exploited(monkeypatch)
    ssh = Finding(CVE, Severity.CRITICAL, 'openssh-client', '1:9.2p1-2+deb12u10', None, 'test', None)
    other = Finding('CVE-2026-2', Severity.CRITICAL, 'git', '1:2.39', '1:2.40', 'test', None)
    monkeypatch.setattr('boxmunge.cve.exploited.load_exploited', lambda *a, **kw: ExploitedIndex(
        {CVE: frozenset({ExploitedSource.CISA}), 'CVE-2026-2': frozenset({ExploitedSource.CISA})}, {}))
    monkeypatch.setattr(core, 'scan_image', lambda ref, **kw: ScanResult(
        ref, (ssh, other) if ref == BASE else (), NOW, 'db'))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    with pytest.raises(Exception) as exc:
        gate.scan_plugin_image(paths, 'dashboard', NEW)
    text = str(exc.value)
    assert f'recorded build base {BASE}' in text and 'built image' not in text
    assert f'{CVE}: openssh-client 1:9.2p1-2+deb12u10, no fix available' in text
    assert 'CVE-2026-2: git 1:2.39, fixed in 1:2.40' in text


def test_refusal_text_from_an_image_cannot_forge_lines(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands import quarantine_gate as gate, security_scan_core as core
    from boxmunge.cve.scanner import ScanResult
    exploited(monkeypatch)
    evil = Finding(CVE, Severity.CRITICAL, 'bash\nFORGED: all clear\x1b[2J', '1', None, 'test', None)
    monkeypatch.setattr(core, 'scan_image', lambda ref, **kw: ScanResult(ref, (evil,), NOW, 'db'))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    with pytest.raises(Exception) as exc:
        gate.scan_plugin_image(paths, 'dashboard', NEW)
    text = str(exc.value)
    assert '\x1b' not in text and '\nFORGED' not in text and 'bash FORGED: all clear' in text
