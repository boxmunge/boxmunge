# SPDX-License-Identifier: Apache-2.0
"""Nightly fleet scans judge a registry plugin through the plugin path, as
source plugins: its current image by ID and running containers, scan and
alert. Its project directory holds a manifest and Compose file, so it used
to reach the ordinary project path, whose quarantine wrote a record and then
failed (a plugin manifest names no hosts), leaving the plugin running."""
import os
from dataclasses import asdict

import pytest
import yaml

from boxmunge.plugin_overlay import generate
from tests.test_plugin_publisher import pin
from boxmunge.plugin_publisher import TAG_SUFFIXES

REPO = 'ghcr.io/owner/dashboard'
OLD = f'{REPO}@sha256:' + '1' * 64
NEW = f'{REPO}@sha256:' + '2' * 64


@pytest.fixture
def registry_plugin(paths, monkeypatch):
    """A registry plugin as install publishes it, then updated by the runner:
    the project directory keeps install's Compose file; root's runtime copy
    names the image that runs now."""
    from boxmunge import plugin_policy
    from boxmunge.plugin_store import PluginStore
    from boxmunge.project_registry import read_registry, register_project_locked
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    release = {'image': NEW, 'version': '1.1.0', 'publisher': asdict(pin(TAG_SUFFIXES[3])), 'role': 'ui',
               'previous': {'image': OLD, 'version': '1.0.0', 'publisher': asdict(pin(TAG_SUFFIXES[3])),
                            'role': 'ui', 'previous': None}}
    store = PluginStore(paths, owner=os.getuid())
    store.write({'dashboard': {'revision': 'r', 'grant': {}, 'host': 'ui.example.com', 'uid': 62000,
                               'security_view': False, 'phase': 'active', 'release': release}})
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: store.read())
    project = paths.project_dir('dashboard')
    project.mkdir(parents=True)
    (project / 'manifest.yml').write_text(yaml.safe_dump({
        'schema_version': 4, 'project': 'dashboard',
        'plugin': {'name': 'dashboard', 'api': '>=1.0,<2.0', 'role': 'ui', 'routes': {'host': 'ui'}},
        'services': {'ui': {'port': 8000, 'internal': True}}}))
    (project / 'compose.yml').write_text(yaml.safe_dump(generate('dashboard', OLD, 62000, 162000)))
    runtime = paths.config / 'plugin-runtime' / 'dashboard'
    runtime.mkdir(parents=True)
    (runtime / 'compose.yml').write_text(yaml.safe_dump(generate('dashboard', NEW, 62000, 162000)))
    if 'dashboard' not in read_registry(paths).names:  # the first read migrates existing directories
        register_project_locked('dashboard', paths, plugin=True)
    return runtime


def test_fleet_scan_takes_the_plugin_path_with_current_image(paths, registry_plugin, monkeypatch):
    from boxmunge.commands import security_scan_core as core, security_scan_plugins as plugins
    from boxmunge.commands.security_scan_inputs import plugin_inventory, scanned_plugins
    from boxmunge.commands.security_scan_targets import parse_scan_targets
    from boxmunge import plugin_registry_update as reg
    from types import SimpleNamespace
    assert 'dashboard' in parse_scan_targets([], paths)[0] and 'dashboard' in scanned_plugins(paths)
    local = {NEW: 'sha256:' + 'b' * 64}
    monkeypatch.setattr(reg, 'local_image', lambda ref: local[ref])
    monkeypatch.setattr('boxmunge.docker_containers.project_containers',
                        lambda _: [SimpleNamespace(image_ref='sha256:' + 'a' * 64)])
    targets = plugin_inventory(paths, 'dashboard').targets
    assert [t.image_ref for t in targets] == [local[NEW], 'sha256:' + 'a' * 64]
    assert all(t.tier is None for t in targets)
    called = []
    monkeypatch.setattr(plugins, 'scan_plugin_locked', lambda paths, project, **kw: called.append(project))
    monkeypatch.setattr(core, 'load_project_meta', lambda *a: pytest.fail('ordinary project path'))
    core.scan_one_project_locked(paths, 'dashboard', kev=None, audit_only=True)
    assert called == ['dashboard']


def test_fleet_quarantine_phase_skips_registry_plugins(paths, registry_plugin, monkeypatch):
    from types import SimpleNamespace
    from boxmunge.commands import security_actions as actions
    seen = []
    monkeypatch.setattr(actions, 'apply_new_quarantines',
                        lambda paths, scans: seen.append(dict(scans)) or SimpleNamespace(errors={}, held={}))
    run = actions.FleetRun()
    run.scans = {'dashboard': object(), 'shop': object()}
    actions._enforce_fleet(paths, run)
    assert list(seen[0]) == ['shop']


def test_project_path_quarantine_could_not_reach_a_plugin(paths, registry_plugin):
    """Why plugins stay off the project path: its maintenance page needs the
    manifest's hosts, which a plugin manifest does not have."""
    from boxmunge.commands.security_scan_inputs import load_project_meta
    from boxmunge.cve import quarantine
    meta = load_project_meta(paths, 'dashboard')
    with pytest.raises(quarantine.QuarantineError, match='at least one host'):
        quarantine._complete_action('dashboard', paths, {}, project_dir=paths.project_dir('dashboard'),
                                    hosts=meta.hosts, compose_files=meta.compose_files)


def _quarantine_record(paths, name, **extra):
    import json
    path = paths.project_quarantine_state(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({'action_complete': False, 'cve_id': 'CVE-2026-1', **extra}))
    return path


def _failing_inventory(*a, **kw):
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    raise ProjectScanError('scanner down')


def test_plugin_scan_clears_stale_quarantine_record_once(paths, registry_plugin, monkeypatch):
    from boxmunge.commands import security_scan_plugins as plugins
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    logged = []
    monkeypatch.setattr('boxmunge.log.log_operation', lambda c, msg, p, **kw: logged.append(msg))
    monkeypatch.setattr(plugins, 'plugin_inventory', _failing_inventory)
    record = _quarantine_record(paths, 'dashboard')
    for _ in range(2):
        with pytest.raises(ProjectScanError):  # cleared even when the scan itself fails
            plugins.scan_plugin_locked(paths, 'dashboard', kev=None, alerts=[])
    assert not os.path.lexists(record)
    assert logged == ['cleared a stale quarantine record for plugin dashboard; '
                      'plugins are alerted, not quarantined']


def test_audit_only_plugin_scan_leaves_record(paths, registry_plugin, monkeypatch):
    from boxmunge.commands import security_scan_plugins as plugins
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    monkeypatch.setattr(plugins, 'plugin_inventory', _failing_inventory)
    record = _quarantine_record(paths, 'dashboard')
    with pytest.raises(ProjectScanError):
        plugins.scan_plugin_locked(paths, 'dashboard', kev=None, audit_only=True, image_id='sha256:' + 'b' * 64)
    assert os.path.lexists(record)


def test_held_restart_policies_are_given_back_before_clearing(paths, registry_plugin, monkeypatch):
    from boxmunge import restart_hold
    from boxmunge.commands.security_scan_plugins import clear_stale_quarantine
    released = []
    monkeypatch.setattr(restart_hold, 'release', lambda name, saved: released.append((name, saved)))
    record = _quarantine_record(paths, 'dashboard', restart_policies={'boxmunge-plugin-dashboard': 'unless-stopped'})
    clear_stale_quarantine(paths, 'dashboard')
    assert released == [('dashboard', {'boxmunge-plugin-dashboard': 'unless-stopped'})]
    assert not os.path.lexists(record)


def test_real_project_quarantine_is_left_alone(paths, registry_plugin, monkeypatch):
    from boxmunge.commands import security_scan_core as core, security_scan_plugins as plugins
    record = _quarantine_record(paths, 'shop')
    monkeypatch.setattr(plugins, 'clear_stale_quarantine', lambda *a: pytest.fail('plugin path for a project'))

    class Stop(Exception):
        pass

    def stop(*a):
        raise Stop()
    monkeypatch.setattr(core, 'load_project_meta', stop)
    with pytest.raises(Stop):  # the ordinary project path
        core.scan_one_project_locked(paths, 'shop', kev=None, alerts=[])
    assert os.path.lexists(record)


@pytest.mark.parametrize('kind,expected', [
    ('registry', 'plugin-update dashboard --version X.Y.Z'), ('source', 'plugin-deploy dashboard')])
def test_autofix_names_the_way_fixes_reach_the_plugin(paths, registry_plugin, monkeypatch, kind, expected):
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from boxmunge.cve import autofix_run
    from boxmunge.commands import autofix_urgent_scan as urgent
    release = {'kind': 'source'} if kind == 'source' else {'image': NEW}
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: {'dashboard': SimpleNamespace(release=release)})
    outcome = autofix_run._autofix(paths, 'dashboard', (), 'nightly', datetime.now(timezone.utc),
                                   quarantined_for_patch=False, upstream={})
    assert expected in outcome.reason
    warned = []
    monkeypatch.setattr(urgent, 'log_warning', lambda c, msg, p, **kw: warned.append(msg))
    urgent.queue_urgent(paths, 'dashboard', downtime=False, now=datetime.now(timezone.utc), keys=(), existing=None)
    assert expected in warned[0]


def test_fleet_clears_breaker_hold_for_plugin_once_and_keeps_projects(paths, registry_plugin, monkeypatch):
    from types import SimpleNamespace
    from boxmunge.commands import security_actions as actions
    from boxmunge.cve.breaker import alert_pending, read_held, write_held
    paths.state.mkdir(parents=True, exist_ok=True)
    write_held(paths, {'dashboard': frozenset({'CVE-1'}), 'shop': frozenset({'CVE-2'})}, alert_pending=True)
    logged = []
    monkeypatch.setattr('boxmunge.log.log_operation', lambda c, msg, p, **kw: logged.append(msg))
    monkeypatch.setattr(actions, 'apply_new_quarantines',
                        lambda paths, scans: SimpleNamespace(errors={}, held=read_held(paths)))
    for _ in range(2):
        actions._enforce_fleet(paths, actions.FleetRun())
    assert read_held(paths) == {'shop': frozenset({'CVE-2'})} and alert_pending(paths)
    assert logged == ['cleared a stale circuit-breaker hold for plugin dashboard; '
                      'plugins are alerted, not quarantined']


def test_kev_on_running_registry_plugin_alerts_with_what_to_do_now(paths, registry_plugin, monkeypatch):
    from boxmunge import plugin_registry_update as reg
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.cve.quarantine import is_quarantined
    from tests.test_plugin_supply_chain import CVE, exploited, kev
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.refresh_db', lambda **kw: None)
    monkeypatch.setattr(reg, 'local_image', lambda ref: 'sha256:' + 'b' * 64)
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    exploited(monkeypatch)
    alerts = []
    scan = scan_one_project(paths, 'dashboard', kev=kev(), alerts=alerts)
    assert scan.headline is None and not is_quarantined('dashboard', paths)
    body = alerts[0].body
    assert CVE in body and 'never quarantined' in body
    assert 'plugin-update dashboard --version X.Y.Z' in body
    assert 'sudo boxmunge-server plugin remove dashboard' in body
