# SPDX-License-Identifier: Apache-2.0
"""Conditions that stop being warnings after their operator remedy succeeds."""
import json

import pytest
import yaml

from boxmunge import plugin_policy, plugin_redeploy  # noqa: F401 (load scanner before lifecycle stubs)
from boxmunge.commands.plugin_cmd import run
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_snapshot import publish
from boxmunge.plugin_root_flags import RootFlags
from tests.test_plugin_access_cmd import owner as owner_fixture
from tests.test_plugin_a4_fixes2 import source_install
from tests.test_plugin_consent_snapshot import active
from tests.test_plugin_grant_migration import migration as migration_fixture, registration
from tests.test_plugin_lifecycle import install, manager as manager_fixture
from tests.test_plugin_supply_chain import scanner as scanner_fixture, source_plugin as source_plugin_fixture, kev

owner = owner_fixture
migration = migration_fixture
manager = manager_fixture
scanner = scanner_fixture
source_plugin = source_plugin_fixture


def test_invalid_registry_line_warns_without_blocking_migration(paths, migration, monkeypatch):
    active(paths)
    (paths.state / 'projects.txt').write_text('../stray\nshop\n')
    monkeypatch.setattr(migration, 'publish', publish)
    lines = migration.migrate_grants(paths)
    assert any(line.startswith('WARNING: ../stray:') for line in lines)
    # The real publisher refuses the bad registry independently, and is isolated too.
    assert any(line.startswith('WARNING: shop:') for line in lines)
    assert (paths.state / migration.MARKER).exists()


def test_new_install_placeholder_is_not_a_legacy_grant_change(paths, migration):
    registration(paths, {'shop': 'observe'})
    migration.migrate_grants(paths)
    doc = yaml.safe_load((paths.config / 'plugins.yml').read_text())
    doc['plugins']['new-plugin'] = dict(revision='new', grant={'new-plugin': 'observe'},
                                      host='new.example.com', uid=62001, phase='active')
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    assert migration.migrate_grants(paths) == []


def test_project_snapshot_resolves_missing_migrated_grant_notice(paths, migration, monkeypatch):
    from boxmunge.health_checks.plugin_access import check_plugin_access
    registration(paths, {'shop': 'observe'})
    (paths.state / 'projects.txt').write_text('')
    migration.migrate_grants(paths)
    active(paths, {'allow': {'dashboard': 'observe'}})
    publish(paths, 'shop')
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: {'dashboard': object()})
    assert 'nonexistent project shop' not in check_plugin_access(paths).detail


def test_newer_clear_fleet_scan_resolves_heal_scan_warning(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.health_checks import plugin_scan
    from boxmunge.plugin_admission import scan_warning
    scan_warning(paths, 'dashboard', 'old heal scanner failure')
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan_one_project(paths, 'dashboard', kev=kev(), alerts=[])
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    check = plugin_scan.check_plugin_scan(paths)
    assert check.status == 'ok', check.detail


def test_show_missing_snapshot_for_deployed_project_names_publish(paths, owner, capsys):
    active(paths)
    BoxConsent.create_empty(paths)
    run(['access', 'show'], paths)
    assert 'STALE: not applied;' in capsys.readouterr().out


def test_list_json_includes_root_opt_ins(manager, paths, monkeypatch, capsys):
    install(manager)
    BoxConsent.add(paths, '*', 'dashboard', 'manage', 'root')
    RootFlags.set_security(paths, 'dashboard', True)
    monkeypatch.setattr('boxmunge.commands.plugin_cmd.PluginStore', lambda _: manager.store)
    capsys.readouterr()
    run(['list', '--json'], paths)
    entry = json.loads(capsys.readouterr().out)['dashboard']
    assert entry['root_wildcard'] == 'manage' and entry['security_flag'] is True


def test_unknown_admission_clean_scan_admits_the_image_and_clears_the_notice(manager, paths, monkeypatch):
    from boxmunge.plugin_admission import admitted_image, forget, warnings
    source_install(manager, monkeypatch)
    forget(paths, 'dashboard')
    problems = manager.heal(republish_ui=False)
    assert not any('admitted image unknown' in problem for problem in problems)
    assert admitted_image(paths, 'dashboard') is not None and 'dashboard' not in warnings(paths)
    assert not any('admitted image unknown' in problem for problem in manager.heal(republish_ui=False))
    monkeypatch.setattr(manager.backend, 'remove', lambda *a, **kw: None)
    manager.remove('dashboard')
    assert admitted_image(paths, 'dashboard') is None


def test_unknown_admission_failed_scan_alerts_and_does_not_admit(manager, paths, monkeypatch):
    from boxmunge.plugin_admission import admitted_image, forget
    source_install(manager, monkeypatch)
    forget(paths, 'dashboard')
    def refuse(*args):
        raise ValueError('scanner offline')
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.scan_plugin_image', refuse)
    problems = manager.heal(republish_ui=False)
    assert any('admitted image unknown' in problem and 'scanner offline' in problem for problem in problems)
    assert admitted_image(paths, 'dashboard') is None


@pytest.mark.parametrize('record', ['{}', '{"project_id":"registered-only"}', '{', '{"current_ref":null}'])
def test_health_distinguishes_undeployed_registration_from_damaged_state(paths, owner, monkeypatch, record):
    from boxmunge.health_checks.plugin_access import check_plugin_access
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: {})
    paths.project_deploy_state('shop').write_text(record)
    BoxConsent.create_empty(paths)
    check = check_plugin_access(paths)
    undeployed = record in {'{}', '{"project_id":"registered-only"}'}
    assert (check.status == 'ok') is undeployed
    assert ('not deployed yet' in check.detail) is undeployed
    run(['access', 'show'], paths)


@pytest.mark.parametrize('sink', ['state', 'audit'])
def test_heal_scan_alert_record_failure_keeps_admitted_image_running(manager, monkeypatch, sink):
    source_install(manager, monkeypatch)
    def failure(*args, **kwargs):
        raise OSError('scan report unavailable')
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.scan_plugin_image', failure)
    if sink == 'state':
        monkeypatch.setattr('boxmunge.plugin_admission.scan_warning', failure)
    else:
        append = manager.audit.append
        def append_scan(record):
            if record['action'] == 'plugin.heal.scan':
                failure()
            return append(record)
        monkeypatch.setattr(manager.audit, 'append', append_scan)
    manager.backend.calls.clear()
    problems = manager.heal(republish_ui=False)
    assert 'activate' in manager.backend.calls
    assert any('scan report unavailable' in problem for problem in problems)
