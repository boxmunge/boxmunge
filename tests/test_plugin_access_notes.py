# SPDX-License-Identifier: Apache-2.0
"""Current grants determine whether historical access notes need action."""
import os

import pytest
import yaml

from boxmunge import plugin_policy, plugin_store
from boxmunge.commands.plugin_access_cmd import _show
from boxmunge.health_checks.plugin_access import check_plugin_access
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags
from tests.test_plugin_consent_snapshot import active
from boxmunge.plugin_consent_snapshot import publish


# Lines the 0.13.1 migration recorded, in its words.
NARROWED = ('WARNING: dashboard: legacy access narrowed: legacy observe included project.logs and security.project; '
            'these now need `plugin access sensitive add dashboard --read logs --project <p>` or '
            '`plugin access sensitive add dashboard --read security --project <p>`, respectively.')
OBSERVED = ['WARNING: dashboard: future projects need explicit consent; to restore all-projects observe, run '
            '`sudo boxmunge-server plugin access add dashboard --project "*" --level observe`.', NARROWED]
OPERATED = ['WARNING: dashboard: future projects are not auto-covered because a named observe exception exists; '
            'after removing the exception reasoning, run `sudo boxmunge-server plugin access add dashboard '
            '--project "*" --level manage`.',
            'WARNING: security_view for dashboard not migrated: it only allowed viewing; the new flag also allows '
            'ending sessions; run `plugin access security dashboard on` to opt in',
            NARROWED + ' Legacy operate no longer enables project.promote, project.stage; manage refuses these operations.']


@pytest.fixture
def notes(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': object()})
    (paths.state / 'projects.txt').write_text('shop\nblog\n')
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'migrated')
    BoxConsent.add(paths, 'blog', 'dashboard', 'observe', 'migrated')
    marker = paths.state / 'plugin-access-migrated'
    marker.write_text(yaml.safe_dump({'source_revision': 'absent', 'notices': OBSERVED}))
    marker.chmod(0o644)
    return marker


def test_completed_recommendations_clear_in_health_and_show(paths, notes, capsys):
    original = notes.read_bytes()
    assert 'future projects need explicit consent' in check_plugin_access(paths).detail
    BoxConsent.add(paths, '*', 'dashboard', 'observe', 'operator')
    for project in ('shop', 'blog'):
        for read in ('project.logs', 'security.project'):
            RootFlags.grant_sensitive(paths, project, 'dashboard', read)
    check = check_plugin_access(paths)
    assert check.status == 'ok'
    assert 'future projects need explicit consent' not in check.detail
    assert 'legacy access narrowed' not in check.detail
    _show(paths, 'dashboard')
    output = capsys.readouterr().out
    assert 'future projects need explicit consent' not in output
    assert 'legacy access narrowed' not in output
    assert notes.read_bytes() == original
    RootFlags.revoke_sensitive(paths, 'blog', 'dashboard', 'security.project')
    assert 'legacy access narrowed' in check_plugin_access(paths).detail
    BoxConsent.remove(paths, '*', 'dashboard')
    assert 'future projects need explicit consent' in check_plugin_access(paths).detail


def test_partial_sensitive_grants_keep_note(paths, notes):
    for read in ('project.logs', 'security.project'):
        RootFlags.grant_sensitive(paths, 'shop', 'dashboard', read)
    assert 'legacy access narrowed' in check_plugin_access(paths).detail


def test_missing_plugin_project_consent_is_information_with_removal_steps(paths, monkeypatch, capsys):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {})
    active(paths, {'allow': {'optimus-ui': 'observe'}})
    publish(paths, 'shop')
    BoxConsent.create_empty(paths)
    check = check_plugin_access(paths)
    assert check.status == 'ok'
    assert 'waits for plugin optimus-ui to be installed' in check.detail
    assert 'plugins.allow' in check.detail and 'redeploy shop' in check.detail
    _show(paths, 'optimus-ui')
    output = capsys.readouterr().out
    assert 'waits for plugin optimus-ui to be installed' in output
    assert 'plugins.allow' in output and 'redeploy shop' in output


def test_manage_recommendation_needs_manage_and_keeps_operation_limits_as_information(paths, notes, capsys):
    notes.write_text(yaml.safe_dump({'source_revision': 'absent', 'notices': OPERATED}))
    BoxConsent.add(paths, '*', 'dashboard', 'observe', 'operator')
    assert 'future projects are not auto-covered' in check_plugin_access(paths).detail
    BoxConsent.add(paths, '*', 'dashboard', 'manage', 'operator')
    assert 'future projects are not auto-covered' not in check_plugin_access(paths).detail
    assert 'security_view for dashboard not migrated' in check_plugin_access(paths).detail
    RootFlags.set_security(paths, 'dashboard', True)
    for project in ('shop', 'blog'):
        for read in ('project.logs', 'security.project'):
            RootFlags.grant_sensitive(paths, project, 'dashboard', read)
    check = check_plugin_access(paths)
    assert check.status == 'ok'
    assert 'security_view for dashboard not migrated' not in check.detail
    assert 'legacy operate no longer enables' in check.detail
    _show(paths, 'dashboard')
    output = capsys.readouterr().out
    assert 'WARNING:' not in output
    assert 'legacy operate no longer enables' in output


def test_an_unusable_access_file_is_the_error_shown(paths, notes):
    paths.access_file.write_text('version: broken\n')
    check = check_plugin_access(paths)
    assert check.status == 'error' and 'config/access.yml' in check.detail


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'hardlink', 'oversize', 'malformed', 'mode', 'owner'])
def test_an_unsafe_record_is_refused_and_absent_means_no_notices(paths, notes, monkeypatch, tmp_path, kind):
    from boxmunge.plugin_access_notices import recorded_notices
    assert recorded_notices(paths) == OBSERVED
    body = notes.read_bytes()
    if kind == 'mode':
        notes.chmod(0o666)
    elif kind == 'owner':
        monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid() + 1)
    elif kind == 'oversize':
        notes.write_bytes(b' ' * (64 * 1024 + 1))
    elif kind == 'malformed':
        notes.write_text('notices: [1]')
    else:
        notes.unlink()
        assert recorded_notices(paths) == []
        other = tmp_path / 'other'
        other.write_bytes(body)
        if kind == 'symlink':
            notes.symlink_to(other)
        elif kind == 'hardlink':
            os.link(other, notes)
        else:
            os.mkfifo(notes)
    with pytest.raises((OSError, ValueError)):
        recorded_notices(paths)


def test_a_project_registered_after_the_migration_does_not_keep_the_note_alive(paths, notes):
    BoxConsent.add(paths, '*', 'dashboard', 'observe', 'operator')
    for project in ('shop', 'blog'):
        for read in ('project.logs', 'security.project'):
            RootFlags.grant_sensitive(paths, project, 'dashboard', read)
    (paths.state / 'projects.txt').write_text('shop\nblog\npathos\n')      # covered by "*", no sensitive grants
    assert 'legacy access narrowed' not in check_plugin_access(paths).detail
    RootFlags.revoke_sensitive(paths, 'blog', 'dashboard', 'security.project')
    assert 'legacy access narrowed' in check_plugin_access(paths).detail     # a migrated project still counts


def test_a_grant_on_a_project_that_never_existed_is_information(paths, notes):
    from boxmunge.plugin_access_notices import current_notices
    from boxmunge.plugin_access import BoxConsent as Box
    line = ('WARNING: dashboard: grant on nonexistent project ghost not migrated; '
            'add explicit consent after registering the project')
    box = Box.load(paths)
    assert current_notices([line], box=box, flags=None, projects={'shop'})[0].startswith('INFO: dashboard: grant on')
    BoxConsent.add(paths, 'ghost', 'dashboard', 'observe', 'operator')
    # Once the project exists the line is left for health to resolve from its consent, as before.
    assert current_notices([line], box=Box.load(paths), flags=None, projects={'shop', 'ghost'}) == [line]


def test_the_note_resolves_when_no_narrowed_project_is_left(paths, notes):
    assert 'legacy access narrowed' in check_plugin_access(paths).detail
    (paths.state / 'projects.txt').write_text('pathos\n')                  # shop and blog are gone
    assert 'legacy access narrowed' not in check_plugin_access(paths).detail


def test_chippers_case_an_operator_wildcard_and_an_absent_project_is_information(paths, notes):
    from boxmunge.plugin_access_notices import current_notices
    BoxConsent.add(paths, '*', 'dashboard', 'observe', 'operator via plugin access')
    line = ('WARNING: dashboard: grant on nonexistent project ghost not migrated; '
            'add explicit consent after registering the project')
    out = current_notices([line], box=BoxConsent.load(paths), flags=None, projects={'pathos'})
    assert out and out[0].startswith('INFO: dashboard: grant on nonexistent project ghost')


def test_show_filters_migration_notes_to_the_named_plugin(paths, notes, capsys):
    marker = paths.state / 'plugin-access-migrated'
    data = yaml.safe_load(marker.read_text())
    data['notices'] = ['WARNING: other: migrated all-projects operate to root "*": manage; this includes future projects.',
                       'WARNING: security_view for other not migrated: it only allowed viewing; x',
                       'INFO: dashboard: legacy operate stays.', 'WARNING: dashboardx: unrelated.']
    marker.write_text(yaml.safe_dump(data))
    _show(paths, 'dashboard')
    out = capsys.readouterr().out
    assert 'INFO: dashboard: legacy operate stays.' in out
    assert 'other' not in out and 'dashboardx' not in out
    _show(paths, None)
    out = capsys.readouterr().out
    assert 'WARNING: other:' in out and 'security_view for other' in out
