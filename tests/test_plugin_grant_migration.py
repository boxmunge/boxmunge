# SPDX-License-Identifier: Apache-2.0
"""The 0.13.0 decision table, including the two deliberate narrowings."""
import importlib.util
import os
from pathlib import Path
import sys

import pytest
import yaml

from boxmunge import plugin_policy
from boxmunge.api.principal import Tier
from boxmunge.api.result import ActionError
from boxmunge.plugin_access import BoxConsent, Need, resolve
from boxmunge.plugin_consent_schema import parse_project_consent
from boxmunge.plugin_policy import BoxPolicy
from boxmunge.plugin_root_flags import RootFlags
from boxmunge.state import StateError


def legacy_module(name):
    path = Path(__file__).parent / 'fixtures/plugin_access_0130' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


legacy = legacy_module('legacy_plugin_grants')
legacy_map = legacy_module('legacy_plugin_grant_map')


@pytest.fixture
def migration(paths, monkeypatch):
    from boxmunge import plugin_grant_migration as migration
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    (paths.state / 'projects.txt').write_text('shop\nblog\n')
    monkeypatch.setattr(migration, 'publish', lambda paths, project: None)
    return migration


def registration(paths, named=None, default=None, security=False):
    entry = dict(revision='r1', grant=named or {}, host='dashboard.example.com', uid=62000,
                 security_view=security)
    if default:
        entry['all'] = default
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump({'version': 1, 'plugins': {'dashboard': entry}}))
    return entry


@pytest.mark.parametrize('named,default', [({}, None), ({'shop': 'observe'}, None),
    ({'shop': 'operate'}, None), ({}, 'observe'), ({'shop': 'operate'}, 'observe'),
    ({}, 'operate'), ({'shop': 'observe'}, 'operate'), ({'missing': 'observe'}, 'operate'),
    ({'missing': 'operate'}, None)])
@pytest.mark.parametrize('project', ['shop', 'blog', 'missing'])
@pytest.mark.parametrize('need', [Need.APP_DATA, Need.APP_ACTION, Need.PLATFORM_ACTION('project.pause')])
def test_migration_preserves_effective_access_exactly(paths, migration, named, default, project, need):
    if named or default:
        legacy_map.registration(named, default)
    registration(paths, named, default)
    old = legacy.PluginGrant('dashboard', 'r1', {p: Tier(t) for p, t in named.items()},
                             Tier(default) if default else None, 'dashboard.example.com', 62000)
    before = True
    try:
        old.require(Tier.OBSERVE if need == Need.APP_DATA else Tier.OPERATE, project)
    except ActionError:
        before = False
    lines = migration.migrate_grants(paths)
    after = resolve(BoxPolicy(), BoxConsent.load(paths), parse_project_consent(None),
                    'dashboard', project, need, flags=RootFlags.load(paths)).allowed
    # Missing projects and expanded all-operate scopes intentionally lose coverage.
    expected = before if project in {'shop', 'blog'} or (default == 'operate' and 'observe' not in named.values()) else False
    assert after == expected
    assert not after or before
    if default == 'operate' and 'observe' in named.values():
        assert '*' not in BoxConsent.load(paths).entries
        assert 'future projects are not auto-covered' in '\n'.join(lines)
    if 'missing' in named:
        assert 'missing' in '\n'.join(lines)


@pytest.mark.parametrize('named,default,security', [({}, None, True), ({'shop': 'observe'}, None, True),
    ({}, 'observe', True), ({}, 'operate', True), ({'shop': 'operate'}, 'operate', True),
    ({'shop': 'observe'}, 'operate', True), ({}, 'operate', False)])
def test_security_migrates_only_if_session_end_was_allowed(paths, migration, named, default, security):
    registration(paths, named, default, security)
    old = legacy.PluginGrant('dashboard', 'r1', {p: Tier(t) for p, t in named.items()},
        Tier(default) if default else None, 'dashboard.example.com', 62000, security_view=security)
    allowed = True
    try:
        legacy.require_session_end(old)
    except ActionError:
        allowed = False
    lines = migration.migrate_grants(paths)
    assert ('dashboard' in RootFlags.load(paths).security) is allowed
    if security and not allowed:
        assert 'new flag also allows ending sessions' in '\n'.join(lines)


def test_plugins_yml_untouched(paths, migration):
    registration(paths, {'shop': 'operate'})
    source = paths.config / 'plugins.yml'
    before = source.read_bytes()
    migration.migrate_grants(paths)
    assert source.read_bytes() == before
    assert (paths.config / 'plugin-access.yml').stat().st_mode & 0o777 == 0o644


def test_rerun_same_revision_noop(paths, migration, monkeypatch):
    registration(paths, default='operate', security=True)
    migration.migrate_grants(paths)
    BoxConsent.remove(paths, '*', 'dashboard')
    RootFlags.set_security(paths, 'dashboard', False)
    before = (paths.config / 'plugin-access.yml').read_bytes()
    monkeypatch.setattr(migration, 'publish', lambda *a: pytest.fail('republished completed migration'))
    assert migration.migrate_grants(paths) == []
    assert (paths.config / 'plugin-access.yml').read_bytes() == before
    assert not RootFlags.load(paths).security


def test_migration_crash_before_marker_reruns_cleanly(paths, migration, monkeypatch):
    registration(paths, default='operate', security=True)
    write = migration.atomic_write_bytes
    def crash(path, *args, **kwargs):
        if path.name == 'plugin-access.yml':
            raise OSError('crash before marker')
        return write(path, *args, **kwargs)
    monkeypatch.setattr(migration, 'atomic_write_bytes', crash)
    with pytest.raises(OSError, match='crash'):
        migration.migrate_grants(paths)
    monkeypatch.setattr(migration, 'atomic_write_bytes', write)
    migration.migrate_grants(paths)
    assert BoxConsent.load(paths).entries['*']['dashboard'].tier == 'manage'
    assert RootFlags.load(paths).security == {'dashboard'}
    assert migration.migrate_grants(paths) == []


def test_publish_for_every_project_before_access_is_written(paths, migration, monkeypatch):
    registration(paths, {'shop': 'operate'})
    seen = []
    def publish(paths, project):
        assert not (paths.config / 'plugin-access.yml').exists()
        seen.append(project)
    monkeypatch.setattr(migration, 'publish', publish)
    migration.migrate_grants(paths)
    assert seen == ['blog', 'shop']


def test_publish_failure_leaves_no_completion_marker(paths, migration, monkeypatch):
    registration(paths, default='operate')
    monkeypatch.setattr(migration, 'publish', lambda *a: (_ for _ in ()).throw(ValueError('bad snapshot')))
    with pytest.raises(ValueError, match='bad snapshot'):
        migration.migrate_grants(paths)
    assert not (paths.config / 'plugin-access.yml').exists()


def test_empty_migration_creates_gate(paths, migration):
    migration.migrate_grants(paths)
    assert not BoxConsent.load(paths).entries


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'hardlink', 'oversize'])
def test_registration_source_refuses_unsafe_files(paths, migration, kind, tmp_path):
    registration(paths, {'shop': 'observe'})
    source = paths.config / 'plugins.yml'
    if kind == 'symlink':
        target = tmp_path / 'original'
        source.rename(target)
        source.symlink_to(target)
    elif kind == 'fifo':
        source.unlink()
        os.mkfifo(source)
    elif kind == 'hardlink':
        os.link(source, tmp_path / 'second-link')
    else:
        source.write_bytes(b'x' * (128 * 1024 + 1))
    with pytest.raises((OSError, ValueError, StateError)):
        migration.migrate_grants(paths)
    assert not (paths.config / 'plugin-access.yml').exists()


def test_name_reuse_starts_with_no_consent(paths, migration):
    from tests.test_plugin_consent_snapshot import active
    from boxmunge.plugin_consent_snapshot import publish, clear_project, read_snapshot
    active(paths, {'allow': {'dashboard': 'manage'}})
    publish(paths, 'shop')
    BoxConsent.add(paths, 'shop', 'dashboard', 'manage', 'root')
    RootFlags.grant_sensitive(paths, 'shop', 'dashboard', 'project.logs')
    (paths.state / 'projects.txt').write_text('')
    clear_project(paths, 'shop')
    assert not (paths.config / 'plugin-consent/shop.json').exists()
    active(paths, release='brand-new-project')
    publish(paths, 'shop')
    assert not read_snapshot(paths, 'shop')[1].allow
    assert 'shop' not in BoxConsent.load(paths).entries
    assert 'shop' not in RootFlags.load(paths).sensitive


@pytest.mark.parametrize('flow', ['_run_apply', '_run_full'])
def test_upgrade_migrates_before_regeneration(paths, migration, monkeypatch, flow):
    from boxmunge.commands import upgrade_cmd
    from types import SimpleNamespace
    seen = []
    monkeypatch.setattr(migration, 'migrate_grants', lambda p: seen.append('migration') or [])
    monkeypatch.setattr(upgrade_cmd, 'create_stash', lambda p: SimpleNamespace(path=Path('stash')))
    def regenerate(*a):
        assert seen == ['migration']
        raise upgrade_cmd.UpgradeGateError('stop after ordering assertion')
    monkeypatch.setattr(upgrade_cmd, '_migrate_regenerate_reload', regenerate)
    monkeypatch.setattr(upgrade_cmd, '_gate_failed', lambda *a: 1)
    fn = getattr(upgrade_cmd, flow)
    assert fn(paths, '0.13.0', '0.13.1', *([True] if flow == '_run_full' else [])) == 1


def test_missing_project_grant_is_reported_in_health(paths, migration, monkeypatch):
    from boxmunge import plugin_store
    from boxmunge.health_checks.plugin_access import check_plugin_access
    registration(paths, {'missing': 'operate'})
    migration.migrate_grants(paths)
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': object()})
    health = check_plugin_access(paths)
    assert 'nonexistent project missing not migrated' in health.detail


def test_later_registry_edits_do_not_replay_revoked_legacy_access(paths, migration):
    registration(paths, default='operate')
    migration.migrate_grants(paths)
    BoxConsent.remove(paths, '*', 'dashboard')
    registration(paths, default='operate', security=True)
    assert migration.migrate_grants(paths) == []
    assert not BoxConsent.load(paths).entries
    assert not RootFlags.load(paths).security


def test_all_observe_expansion_reports_future_scope_and_remedy(paths, migration):
    registration(paths, default='observe')
    lines = '\n'.join(migration.migrate_grants(paths))
    assert '2 existing projects' in lines
    assert 'future projects need explicit consent' in lines
    assert '--project "*" --level observe' in lines
