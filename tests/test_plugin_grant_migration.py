# SPDX-License-Identifier: Apache-2.0
"""The 0.13.0 decision table, including the two deliberate narrowings."""
import importlib.util
import hashlib
import json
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
    from boxmunge import plugin_store
    from functools import partial
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    monkeypatch.setattr(plugin_store, 'PluginStore', partial(plugin_store.PluginStore, owner=os.getuid()))
    (paths.state / 'projects.txt').write_text('shop\nblog\n')
    for project in ('shop', 'blog'):
        paths.project_deploy_state(project).write_text('{}')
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
    publications = []
    monkeypatch.setattr(migration, 'publish', lambda p, name: publications.append(name))
    assert migration.migrate_grants(paths) == []
    assert publications == ['blog', 'shop']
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


def test_publish_failure_warns_and_commits_completion(paths, migration, monkeypatch):
    registration(paths, default='operate')
    monkeypatch.setattr(migration, 'publish', lambda *a: (_ for _ in ()).throw(ValueError('bad snapshot')))
    lines = migration.migrate_grants(paths)
    assert sum('consent snapshot skipped: ValueError: bad snapshot' in line for line in lines) == 2
    assert (paths.state / 'plugin-access-migrated').exists()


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
    assert any('legacy grants changed since migration' in line for line in migration.migrate_grants(paths))
    assert not BoxConsent.load(paths).entries
    assert not RootFlags.load(paths).security


def test_all_observe_expansion_reports_future_scope_and_remedy(paths, migration):
    registration(paths, default='observe')
    lines = '\n'.join(migration.migrate_grants(paths))
    assert '2 existing projects' in lines
    assert 'future projects need explicit consent' in lines
    assert '--project "*" --level observe' in lines


@pytest.mark.parametrize('shape', ['never-deployed', 'git', 'failed-first-deploy'])
def test_real_publish_skips_only_undeployed_project_and_continues(paths, migration, monkeypatch, shape):
    from boxmunge.plugin_consent_snapshot import publish, read_snapshot
    from tests.test_plugin_consent_snapshot import active
    active(paths, {'allow': {'dashboard': 'observe'}})
    registration(paths, default='observe')
    (paths.state / 'projects.txt').write_text('blog\nshop\n')
    paths.project_deploy_state('blog').unlink()
    if shape != 'never-deployed':
        project = paths.project_dir('blog')
        project.mkdir()
        if shape == 'git':
            (project / 'repo').mkdir()
        (project / 'manifest.yml').write_text('plugins: {allow: {dashboard: manage}}')
    monkeypatch.setattr(migration, 'publish', publish)
    lines = migration.migrate_grants(paths)
    assert 'WARNING: blog: consent snapshot skipped: FileNotFoundError:' in '\n'.join(lines)
    assert not (paths.config / 'plugin-consent/blog.json').exists()
    assert read_snapshot(paths, 'shop')[1].allow == {'dashboard': 'observe'}
    assert (paths.state / 'plugin-access-migrated').exists()


def test_real_publish_skips_project_when_deploy_directory_is_absent(paths, migration, monkeypatch):
    from boxmunge.plugin_consent_snapshot import publish
    monkeypatch.setattr(migration, 'publish', publish)
    paths.audit_log.touch(exist_ok=True)
    registration(paths, default='observe')
    for record in paths.deploy_state.iterdir():
        record.unlink()
    paths.deploy_state.rmdir()
    assert not paths.deploy_state.exists()
    lines = migration.migrate_grants(paths)
    assert sum('consent snapshot skipped: FileNotFoundError:' in line for line in lines) == 2


def test_real_publish_skips_legacy_name_and_continues(paths, migration, monkeypatch):
    from boxmunge.plugin_consent_snapshot import publish, read_snapshot
    from tests.test_plugin_consent_snapshot import active
    active(paths)
    registration(paths, default='observe')
    (paths.state / 'projects.txt').write_text('boxmunge-legacy\nshop\n')
    monkeypatch.setattr(migration, 'publish', publish)
    lines = '\n'.join(migration.migrate_grants(paths))
    assert 'boxmunge-legacy' in lines and 'skipped' in lines and 'reserved' in lines
    assert read_snapshot(paths, 'shop')[0] == 'release-one'


@pytest.mark.parametrize('broken', ['missing-manifest', 'missing-audit', 'bad-state', 'bad-consent'])
def test_real_publish_project_error_warns_without_aborting(paths, migration, monkeypatch, broken):
    from boxmunge.plugin_consent_snapshot import publish
    from tests.test_plugin_consent_snapshot import active
    project = active(paths)
    registration(paths, default='operate', security=True)
    if broken == 'missing-manifest':
        (project / 'manifest.yml').unlink()
    elif broken == 'missing-audit':
        paths.audit_log.unlink()
    elif broken == 'bad-state':
        paths.project_deploy_state('shop').write_text('{}')
    else:
        (project / 'manifest.yml').write_text('plugins: {allow: {"*": manage}}')
    monkeypatch.setattr(migration, 'publish', publish)
    lines = migration.migrate_grants(paths)
    assert any(line.startswith('WARNING: shop: consent snapshot skipped:') for line in lines)
    assert (paths.state / 'plugin-access-migrated').exists()
    assert (paths.config / 'plugin-access.yml').exists()
    assert RootFlags.load(paths).security == {'dashboard'}


@pytest.mark.parametrize('broken', ['malformed', 'symlink', 'fifo'])
def test_completed_migration_still_rejects_bad_registrations(paths, migration, broken):
    registration(paths, default='operate')
    migration.migrate_grants(paths)
    source = paths.config / 'plugins.yml'
    source.unlink()
    if broken == 'malformed':
        source.write_text('[')
    elif broken == 'symlink':
        source.symlink_to(paths.config / 'missing')
    else:
        os.mkfifo(source)
    with pytest.raises((OSError, ValueError, StateError)):
        migration.migrate_grants(paths)


def test_completion_is_separate_atomic_owned_record(paths, migration, monkeypatch):
    registration(paths, default='operate')
    revision = 'sha256:' + hashlib.sha256((paths.config / 'plugins.yml').read_bytes()).hexdigest()
    write = migration.atomic_write_bytes
    writes = []
    def record(path, body, **kwargs):
        writes.append((path, kwargs))
        return write(path, body, **kwargs)
    monkeypatch.setattr(migration, 'atomic_write_bytes', record)
    migration.migrate_grants(paths)
    marker = paths.state / 'plugin-access-migrated'
    assert writes[-1] == (marker, {'mode': 0o644, 'owner': (os.getuid(), os.getgid()), 'refuse_link': True})
    assert marker.stat().st_uid == os.getuid()
    assert marker.stat().st_mode & 0o777 == 0o644
    assert yaml.safe_load(marker.read_text())['source_revision'] == revision
    assert set(yaml.safe_load((paths.config / 'plugin-access.yml').read_text())) == {'version', 'entries'}


def test_deleted_consent_does_not_replay_migration(paths, migration):
    registration(paths, default='operate', security=True)
    migration.migrate_grants(paths)
    (paths.config / 'plugin-access.yml').unlink()
    RootFlags.set_security(paths, 'dashboard', False)
    assert migration.migrate_grants(paths) == []
    assert not (paths.config / 'plugin-access.yml').exists()
    assert not RootFlags.load(paths).security
    BoxConsent.create_empty(paths)
    assert migration.migrate_grants(paths) == []
    assert not BoxConsent.load(paths).entries


def test_crash_after_consent_before_separate_marker_can_resume(paths, migration, monkeypatch):
    registration(paths, default='operate', security=True)
    write = migration.atomic_write_bytes
    def crash(path, *args, **kwargs):
        if path.name == 'plugin-access-migrated':
            raise OSError('crash before separate marker')
        return write(path, *args, **kwargs)
    monkeypatch.setattr(migration, 'atomic_write_bytes', crash)
    with pytest.raises(OSError, match='crash before separate marker'):
        migration.migrate_grants(paths)
    assert not (paths.state / 'plugin-access-migrated').exists()
    assert BoxConsent.load(paths).entries['*']['dashboard'].tier == 'manage'
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'explicit root choice')
    monkeypatch.setattr(migration, 'atomic_write_bytes', write)
    migration.migrate_grants(paths)
    assert BoxConsent.load(paths).entries['shop']['dashboard'].origin == 'explicit root choice'
    assert migration.migrate_grants(paths) == []


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'hardlink', 'oversize', 'malformed', 'mode', 'owner'])
def test_invalid_completion_record_fails_without_regranting(paths, migration, monkeypatch, tmp_path, kind):
    registration(paths, default='operate')
    migration.migrate_grants(paths)
    BoxConsent.remove(paths, '*', 'dashboard')
    marker = paths.state / 'plugin-access-migrated'
    marker.write_text(yaml.safe_dump({'source_revision': 'absent', 'notices': []}))
    if kind == 'symlink':
        target = tmp_path / 'original-marker'
        marker.rename(target)
        marker.symlink_to(target)
    elif kind == 'fifo':
        marker.unlink()
        os.mkfifo(marker)
    elif kind == 'hardlink':
        os.link(marker, tmp_path / 'second-marker')
    elif kind == 'oversize':
        marker.write_bytes(b'x' * (plugin_policy.MAX_BYTES + 1))
    elif kind == 'malformed':
        marker.write_text('{}')
    elif kind == 'mode':
        marker.chmod(0o666)
    else:
        monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid() + 1)
    with pytest.raises((OSError, ValueError)):
        migration.migration_notices(paths)
    with pytest.raises((OSError, ValueError)):
        migration.migrate_grants(paths)
    assert not BoxConsent.load(paths, owner=os.getuid()).entries


def test_completed_migration_does_not_validate_later_consent(paths, migration):
    migration.migrate_grants(paths)
    (paths.config / 'plugin-access.yml').write_text('[')
    assert migration.migrate_grants(paths) == []


@pytest.mark.parametrize('named,default,operate', [({'shop': 'observe'}, None, False),
    ({'shop': 'operate'}, None, True), ({}, 'observe', False), ({}, 'operate', True),
    ({'shop': 'observe'}, 'operate', True)])
def test_narrowing_is_one_warning_per_plugin_and_persists_in_health(paths, migration, monkeypatch, named, default, operate):
    from boxmunge import plugin_store
    from boxmunge.api.actions import build_registry
    from boxmunge.health_checks.plugin_access import check_plugin_access
    registration(paths, named, default)
    lines = migration.migrate_grants(paths)
    warnings = [line for line in lines if 'legacy access narrowed' in line]
    assert len(warnings) == 1
    warning = warnings[0]
    assert warning.startswith('WARNING: dashboard:')
    assert 'project.logs' in warning and 'security.project' in warning
    for alias in ('logs', 'security'):
        assert f'plugin access sensitive add dashboard --read {alias} --project <p>' in warning
    refused = {a.name for a in build_registry().actions()
               if a.name.startswith('project.') and a.tier in {Tier.OPERATE, Tier.GOVERN}
               and 'project' in a.params.get('required', []) and a.name not in plugin_policy.ACTION_TIERS}
    assert {'project.stage', 'project.promote', 'project.recover', 'project.rescan'} <= refused
    for op in refused:
        assert (op in warning) is operate
    for op in plugin_policy.ACTION_TIERS:
        assert op not in warning
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': object()})
    assert warning in check_plugin_access(paths).detail
    assert warning in migration.migration_notices(paths)


def test_empty_or_missing_only_grants_have_no_narrowing_warning(paths, migration):
    registration(paths, {'missing': 'operate'})
    assert not any('legacy access narrowed' in line for line in migration.migrate_grants(paths))


def test_upgrade_note_describes_once_only_migration_and_default_reads():
    note = json.loads((Path(__file__).parents[1] / 'upgrade-notes/0.13.1/0.13.1-private-plugin-access.json').read_text())
    text = note['change']
    assert 'once' in text and 'state/plugin-access-migrated' in text
    assert 'never widens custom data and actions' in text
    assert 'all projects' in text
    for read in ('status', 'health', 'jobs', 'project', 'backups', 'cosmetic'):
        assert read in text
