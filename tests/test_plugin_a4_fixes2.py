# SPDX-License-Identifier: Apache-2.0
"""Upgrade retries, rollback-compatible registrations and operator diagnostics."""
import copy
import json
import os
from pathlib import Path

import pytest
import yaml

from boxmunge import plugin_policy, plugin_redeploy  # noqa: F401 (load scanner before lifecycle stubs)
from boxmunge.commands.plugin_cmd import run
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_consent_snapshot import current_snapshot, publish
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.state import StateError
from tests.test_plugin_access_cmd import owner as owner_fixture
from tests.test_plugin_consent_snapshot import active
from tests.test_plugin_grant_migration import legacy, migration as migration_fixture, registration
from tests.test_plugin_lifecycle import install, manager as manager_fixture
from tests.test_plugin_redeploy import NEW, OLD, REQUEST, runner as runner_fixture
from tests.test_plugin_supply_chain import scanner as scanner_fixture, source_plugin as source_plugin_fixture, kev


owner = owner_fixture
migration = migration_fixture
manager = manager_fixture
runner = runner_fixture
scanner = scanner_fixture
source_plugin = source_plugin_fixture


@pytest.mark.parametrize('broken', ['undeployed', 'invalid-plugins', 'reserved', 'mid-switch', 'git-no-ref', 'stray'])
def test_migration_continues_after_real_project_publish_failure(paths, migration, monkeypatch, broken):
    active(paths, {'allow': {'dashboard': 'observe'}})
    registration(paths, {'shop': 'operate'})
    bad = 'boxmunge-legacy' if broken == 'reserved' else 'broken'
    (paths.state / 'projects.txt').write_text(f'{bad}\nshop\n')
    project = paths.project_dir(bad)
    project.mkdir(parents=True)
    paths.project_deploy_state(bad).write_text(json.dumps({'current_ref': 'release-bad', 'deployed_at': 'switch-bad'}))
    (project / 'manifest.yml').write_text('plugins: {allow: {"*": manage}}')
    if broken == 'undeployed':
        paths.project_deploy_state(bad).unlink()
    elif broken == 'mid-switch':
        (project / '.releases').mkdir()
        (project / '.releases/live.json').write_text('{"ref":"different"}')
        (project / 'manifest.yml').write_text('plugins: {allow: {dashboard: observe}}')
    elif broken == 'git-no-ref':
        paths.project_deploy_state(bad).write_text('{"source":"git"}')
    elif broken == 'stray':
        (project / 'manifest.yml').unlink()
        project.rmdir()
    monkeypatch.setattr(migration, 'publish', publish)
    lines = migration.migrate_grants(paths)
    warnings = [line for line in lines if line.startswith(f'WARNING: {bad}:')]
    assert warnings and 'snapshot skipped:' in warnings[0]
    assert current_snapshot(paths, 'shop')[1].allow == {'dashboard': 'observe'}
    assert not (paths.config / f'plugin-consent/{bad}.json').exists()
    assert (paths.state / migration.MARKER).exists()


def test_completed_upgrade_republishes_real_snapshot_without_remigrating(paths, migration, monkeypatch):
    active(paths, {'allow': {'dashboard': 'observe'}})
    registration(paths, default='operate', security=True)
    monkeypatch.setattr(migration, 'publish', publish)
    migration.upgrade_access(paths, '0.13.1')
    BoxConsent.remove(paths, '*', 'dashboard')
    RootFlags.set_security(paths, 'dashboard', False)
    active(paths, {'allow': {'dashboard': 'operate'}}, release='after-rollback')
    migration.upgrade_access(paths, '0.13.2')
    assert current_snapshot(paths, 'shop')[0] == 'after-rollback'
    assert current_snapshot(paths, 'shop')[1].allow['dashboard'] == 'operate'
    assert not BoxConsent.load(paths).entries and not RootFlags.load(paths).security


def test_legacy_projection_change_warns_by_plugin_without_remigration(paths, migration):
    registration(paths, {'shop': 'observe'})
    migration.migrate_grants(paths)
    marker = yaml.safe_load((paths.state / migration.MARKER).read_text())
    assert marker['legacy_grants']['dashboard'].startswith('sha256:')
    entry = registration(paths, {'shop': 'observe'})
    entry.update(revision='new-revision', phase='failed')
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump({'plugins': {'dashboard': entry}, 'version': 1}))
    assert migration.migrate_grants(paths) == []
    registration(paths, {'shop': 'operate'})
    lines = migration.migrate_grants(paths)
    assert any(line.startswith('WARNING: dashboard:') and 'legacy grants changed since migration' in line for line in lines)
    assert BoxConsent.load(paths).entries['shop']['dashboard'].tier == 'observe'
    assert migration.migrate_grants(paths) == lines


def test_completed_upgrade_still_refuses_unreadable_plugins(paths, migration):
    migration.migrate_grants(paths)
    (paths.config / 'plugins.yml').write_text('[')
    with pytest.raises(StateError):
        migration.migrate_grants(paths)


@pytest.mark.parametrize('kind', ['registry', 'starter', 'source'])
def test_new_install_legacy_reader_and_rollback_notice(manager, paths, monkeypatch, capsys, kind):
    from tests.test_plugin_grant_migration import legacy_map
    monkeypatch.setattr(legacy, "registration", legacy_map.registration)
    if kind == 'source':
        from boxmunge import plugin_source
        from tests.test_plugin_source import MANIFEST, IMAGE, stub_source_artifact
        artifact = plugin_source.SourceArtifact(MANIFEST, IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')
        monkeypatch.setattr(plugin_source, 'build_source', stub_source_artifact(artifact))
        result = manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    else:
        if kind == 'starter':
            manifest = yaml.safe_load((Path(__file__).parents[1] / 'plugins/dashboard-starter/manifest.yml').read_text())
            monkeypatch.setattr(manager.backend, 'artifact', lambda *a: {'image': 'registry.example.com/starter@sha256:' + 'a' * 64, 'manifest': manifest})
        result = install(manager)
    assert result['grant'] == {result['name']: 'observe'} and 'all' not in result
    if kind == 'source':
        with pytest.raises(StateError, match='pinned publisher'):
            legacy.PluginGrants(paths, owner=os.getuid()).read()
        assert 'remove source plugins before rolling back to 0.13.0' in capsys.readouterr().out
    else:
        grant = legacy.PluginGrants(paths, owner=os.getuid()).read()[result['name']]
        assert not grant.allows('shop') and grant.all_tier is None
        assert not grant.security_view
        assert set(grant.project_tiers) == {result['name']}


def test_update_does_not_repeat_first_install_consent_notice(manager, paths, capsys):
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'root')
    install(manager)
    capsys.readouterr()
    install(manager)
    assert 'Installing this name makes' not in capsys.readouterr().out


def source_install(manager, monkeypatch):
    from boxmunge import plugin_source
    from tests.test_plugin_source import MANIFEST, IMAGE, stub_source_artifact
    artifact = plugin_source.SourceArtifact(copy.deepcopy(MANIFEST), IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')
    monkeypatch.setattr(plugin_source, 'build_source', stub_source_artifact(artifact))
    return manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)


@pytest.mark.parametrize('known', [True, False])
def test_heal_admitted_image_scanner_failure_alerts_and_keeps_running(manager, paths, monkeypatch, known):
    source_install(manager, monkeypatch)
    from boxmunge.plugin_admission import admitted_image, forget
    assert admitted_image(paths, 'dashboard') == OLD
    if not known:
        forget(paths, 'dashboard')
    def fail(*args):
        raise ValueError('incomplete scan: scanner offline')
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.scan_plugin_image', fail)
    manager.backend.calls.clear()
    problems = manager.heal(republish_ui=False)
    assert 'activate' in manager.backend.calls
    assert any('incomplete scan: scanner offline' in p and 'boxmunge security scan' in p for p in problems)
    from boxmunge.health_checks import plugin_scan
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: manager.store.read())
    assert 'scanner offline' in plugin_scan.check_plugin_scan(paths).detail
    assert manager.store.entries()['dashboard']['phase'] == 'active'


def test_heal_new_image_still_refuses_failed_scan(manager, paths, monkeypatch):
    source_install(manager, monkeypatch)
    entries = manager.store.entries()
    entries['dashboard']['release']['image_id'] = NEW
    manager.store.write(entries)
    monkeypatch.setattr('boxmunge.commands.quarantine_gate.scan_plugin_image', lambda *a: (_ for _ in ()).throw(ValueError('quarantine CVE-test')))
    manager.backend.calls.clear()
    problems = manager.heal(republish_ui=False)
    assert 'activate' not in manager.backend.calls
    assert any('quarantine CVE-test' in p and 'plugin-deploy' in p for p in problems)


@pytest.mark.parametrize('action', ['deploy', 'rollback', 'restore'])
def test_runner_records_admitted_image_on_each_committed_switch(runner, paths, monkeypatch, action):
    run, backend = runner
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    if action == 'rollback':
        entries = run.store.entries()
        entries['dashboard']['release']['previous'] = {**entries['dashboard']['release'], 'image_id': NEW}
        run.store.write(entries)
    if action == 'restore':
        backend.fail = True
    result = run.run_request({**REQUEST, 'action': 'rollback' if action == 'rollback' else 'deploy'}, os.getuid())
    assert result['status'] in {'deployed', 'rolled_back'}
    from boxmunge.plugin_admission import admitted_image
    assert admitted_image(paths, 'dashboard') == backend.running


def test_show_uses_current_snapshot_and_uninstalled_tags(paths, owner, capsys):
    active(paths, {'allow': {'dashboard': 'manage'}})
    publish(paths, 'shop')
    active(paths, release='later')
    BoxConsent.add(paths, '*', 'dashboard', 'operate', 'root')
    run(['access', 'show'], paths)
    output = capsys.readouterr().out
    assert f'STALE: not applied; run `{paths.bin / "boxmunge-consent-snapshot"} publish shop`' in output
    assert 'Project: dashboard / shop: manage' not in output
    assert 'dashboard [not installed]' in output


def test_show_policy_ceiling_and_unavailable_directory(paths, owner, capsys):
    BoxConsent.add(paths, 'shop', 'dashboard', 'manage', 'root')
    (paths.config / 'plugin-policy.yml').write_text('version: 1\napp_action: false\nplatform_actions: []\n')
    (paths.config / 'plugin-consent').symlink_to(paths.projects)
    run(['access', 'show'], paths)
    output = capsys.readouterr().out
    assert output.count('Box policy:') == 1
    assert 'app_action' in output and 'platform_actions' in output
    assert 'capped' in output and 'unavailable' in output


@pytest.mark.parametrize('verb', ['add', 'remove'])
@pytest.mark.parametrize('args', [[], ['--read', 'logs'], ['--project', 'shop']])
def test_sensitive_missing_options_is_usage_error(paths, owner, capsys, verb, args):
    with pytest.raises(SystemExit) as error:
        run(['access', 'sensitive', verb, 'dashboard', *args], paths)
    assert error.value.code == 2
    assert '--project' in capsys.readouterr().err


def test_list_shows_box_wildcard_and_security_flag(manager, paths, monkeypatch, capsys):
    from boxmunge import plugin_store
    install(manager)
    BoxConsent.add(paths, '*', 'dashboard', 'manage', 'root')
    RootFlags.set_security(paths, 'dashboard', True)
    monkeypatch.setattr('boxmunge.commands.plugin_cmd.PluginStore', lambda _: manager.store)
    monkeypatch.setattr(plugin_store, 'installed', lambda _: manager.store.read())
    run(['list'], paths)
    output = capsys.readouterr().out
    assert '*: manage' in output and 'security: on' in output


def test_never_deployed_health_is_informational(paths, owner, monkeypatch):
    from boxmunge.health_checks.plugin_access import check_plugin_access
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: {})
    BoxConsent.create_empty(paths)
    check = check_plugin_access(paths)
    assert check.status == 'ok' and 'shop: not deployed yet' in check.detail
    assert 'publish shop' not in check.detail


def test_resolved_migration_project_warning_disappears(paths, migration, monkeypatch):
    from boxmunge.health_checks.plugin_access import check_plugin_access
    registration(paths, {'missing': 'observe'})
    migration.migrate_grants(paths)
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: {'dashboard': object()})
    assert 'nonexistent project missing' in check_plugin_access(paths).detail
    (paths.state / 'projects.txt').write_text('missing\n')
    BoxConsent.add(paths, 'missing', 'dashboard', 'observe', 'operator')
    assert 'nonexistent project missing' not in check_plugin_access(paths).detail


def test_fresh_clear_plugin_scan_health_is_ok(paths, source_plugin, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.health_checks import plugin_scan
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan_one_project(paths, 'dashboard', kev=kev(), alerts=[])
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: source_plugin.read())
    check = plugin_scan.check_plugin_scan(paths)
    assert check.status == 'ok' and 'last scan clear' in check.detail


def test_scan_and_consent_help_describe_shipped_behavior():
    from boxmunge.commands.security_scan_plugins import SCAN_NOTICE
    from boxmunge.commands.usage import usage_for
    assert 'First installs are scanned by the next fleet scan' not in SCAN_NOTICE
    assert 'heal' in SCAN_NOTICE.lower() and 'admitted' in SCAN_NOTICE
    text = usage_for('plugin-consent')
    assert 'awaits' not in text and 'sudoers' in text


def test_upgrade_downgrade_note_explains_source_removal_and_one_time_grants():
    note = json.loads((Path(__file__).parents[1] / 'upgrade-notes/0.13.1/0.13.1-private-plugin-access.json').read_text())
    text = note['change'] + note['verify']
    assert 'remove source plugins before rolling back to 0.13.0' in text
    assert 'not re-migrated' in text
    assert 'plugins.yml is untouched' not in text
