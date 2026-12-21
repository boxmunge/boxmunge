# SPDX-License-Identifier: Apache-2.0
"""Status screen projections construct fresh closed objects."""
import json
from pathlib import Path

import pytest

from boxmunge.paths import BoxPaths
from plugins import wall_views

G = wall_views.GENERIC_REASON


@pytest.mark.parametrize('name', ['project.logs', 'security.project', 'security.summary', 'app.catalog', 'app.action', 'project.pause'])
def test_sensitive_and_action_sources_refused(name):
    with pytest.raises(ValueError, match='status screen'):
        wall_views.project(name, {'secret': 'do not show'})


def test_job_projection_drops_nested_and_unlisted_fields():
    data = {'id': 'j1', 'action': 'project.pause', 'project': 'shop', 'state': 'failed', 'created_at': 'date',
            'error': {'code': 'failed', 'message': 'secret output'}, 'params': {'secret': 'x'}, 'result': 'secret',
            'principal': 'secret', 'worker': 'secret', 'future': 'secret'}
    expected = {'id': 'j1', 'action': 'project.pause', 'project': 'shop', 'state': 'failed', 'created_at': 'date', 'error': {'code': 'failed'}}
    assert wall_views.project('job.get', data) == expected
    assert wall_views.project('jobs.list', {'jobs': [data]}) == {'jobs': [expected]}
    assert 'params' in data


def test_project_and_backups_closed_projections():
    result = wall_views.project('project.get', {'project': 'shop', 'lifecycle': 'running', 'health': {'status': 'ok', 'last_check': 'date', 'message': 'secret'},
        'deploy': {'deployed_at': 'date', 'ref': 'secret'}, 'paused': {'paused_at': 'time', 'reason': 'secret'},
        'quarantine': {'reason': 'secret'}, 'backup_available': True, 'git_manifest': 'secret', 'failure_reason': 'secret',
        'staging': {'active': True, 'id': 'secret', 'ref': 'secret', 'state': 'ready'}})
    assert result == {'project': 'shop', 'lifecycle': 'running', 'health': {'status': 'ok', 'last_check': 'date'},
                      'deploy': {'deployed_at': 'date'}, 'paused': {'paused_at': 'time'}, 'quarantine': True, 'backup_available': True,
                      'staging': {'active': True}}
    assert wall_views.project('project.get', {'project': 'shop'})['staging'] == {'active': False}
    assert wall_views.project('backups.list', {'project': 'shop', 'snapshots': [{'name': 'secret', 'kind': 'data', 'taken_at': 'date', 'size': 1, 'status': 'signed'}]}) == {
        'snapshots': [{'kind': 'data', 'taken_at': 'date', 'size': 1, 'status': 'signed'}]}


def test_status_and_health_expose_no_freeform_detail():
    result = wall_views.project('status.get', {'projects': [{'project': 'shop', 'status': 'running', 'last_check': 'date', 'deployed_at': 'date', 'error': 'secret',
                                              'quarantine': {'explanation': 'secret'}, 'supply_chain': {'trusted': 3, 'reason': 'secret'}}]})
    assert 'secret' not in json.dumps(result)
    assert result['projects'][0]['status'] == 'running'
    assert result['projects'][0]['project'] == 'shop'
    health = wall_views.project('health.get', {'healthy': False, 'exit_code': 1, 'checks': [{'name': 'ufw', 'status': 'error', 'detail': 'secret'}]})
    assert health == {'healthy': False, 'exit_code': 1, 'checks': [{'name': 'Firewall', 'status': 'error', 'reason': G}]}
    assert 'detail' not in health['checks'][0]


def test_app_data_only_selected_scalars_bounded_rows_and_notice():
    data = {'json': json.dumps([{'safe': 'yes', 'long': 'x'*257, 'nested': {'secret': 'x'}, 'hidden': 'secret', 'count': 2, 'flag': True}]*55), 'next_cursor': 'secret'}
    result = wall_views.project('app.data', data, show=['safe', 'long', 'nested', 'count', 'flag'])
    assert result['rows'] == [{'safe': 'yes', 'count': 2, 'flag': True}]*50
    assert 'next_cursor' not in result and result['omitted_fields'] == 100
    assert 'fields not shown on a status screen' in result['notice']


def test_panel_binding_refuses_client_query_and_unbound_panel():
    layout = {'panels': [{'id': 'cpu', 'type': 'stat', 'source': {'app': '@scope', 'data': 'summary'}, 'params': {'bound': True}, 'show': 'count'}]}
    assert wall_views.panel(layout, 'cpu', 'shop', query='') == ('app.data', {'name': 'summary', 'arguments': '{"bound":true}', 'project': 'shop'}, 'count')
    with pytest.raises(ValueError):
        wall_views.panel(layout, 'cpu', 'shop', query='name=secret')
    with pytest.raises(KeyError):
        wall_views.panel(layout, 'other', 'shop', query='')


@pytest.mark.parametrize('source,field', [
    ('jobs.list', 'jobs'), ('status.get', 'projects'),
    ('backups.list', 'snapshots'), ('themes.list', 'themes'),
])
def test_every_list_projection_has_bounded_rows(source, field):
    assert len(wall_views.project(source, {field: [{}] * 60})[field]) == 50


def test_theme_catalogue_is_closed_and_drops_error_paths():
    data = {'themes': [{'id': 'custom', 'name': 'Custom', 'builtin': False,
                        'version': '1', 'licence': 'MIT', 'error': '/secret/path',
                        'future': {'secret': 'value'}}], 'cursor': 'secret'}
    assert wall_views.project('themes.list', data) == {'themes': [
        {'id': 'custom', 'name': 'Custom', 'builtin': False, 'version': '1', 'licence': 'MIT'}]}


@pytest.mark.parametrize('value', [None, {'nested': 'secret'}, ['secret'], 'x' * 257, float('inf'), float('nan')])
def test_app_data_drops_non_scalars_and_nonfinite_values(value):
    result = wall_views.project('app.data', {'json': json.dumps({'chosen': value})}, show='chosen')
    assert result['rows'] == [{}]
    assert result['omitted_fields'] == 1


@pytest.mark.parametrize('kind', ['app-panels', 'action', 'future-widget'])
def test_panel_type_is_a_fixed_allowlist(kind):
    with pytest.raises(ValueError, match='status screen'):
        wall_views.panel({'panels': [{'id': 'cpu', 'type': kind, 'source': {'box': 'health.get'}}]}, 'cpu', None)


@pytest.mark.parametrize('source', ['project.logs', 'security.project', 'app.action', 'project.pause', 'job.events'])
def test_panel_refuses_sensitive_and_action_bindings(source):
    with pytest.raises(ValueError, match='status screen'):
        wall_views.panel({'panels': [{'id': 'cpu', 'type': 'stat', 'source': {'box': source}}]}, 'cpu', None)


def test_panel_rejects_extra_read_params_and_bounds_jobs():
    value = {'id': 'cpu', 'type': 'stat', 'source': {'box': 'jobs.list'}, 'params': {'limit': 200}}
    assert wall_views.panel({'panels': [value]}, 'cpu', None)[1] == {'limit': 50}
    value['params'] = {'cursor': 'secret'}
    with pytest.raises(ValueError, match='status screen'):
        wall_views.panel({'panels': [value]}, 'cpu', None)


def test_screen_health_names_functions_never_products():
    from boxmunge.commands.health_cmd import _checks
    names = [name for name, _ in _checks(BoxPaths(root=Path('/nonexistent')))]
    checks = [{'name': name, 'status': 'ok', 'detail': 'secret'} for name in names] + [{'name': 'brand-new', 'status': 'warn'}]
    text = json.dumps(wall_views.project('health.get', {'healthy': True, 'exit_code': 0, 'checks': checks}))
    for product in ('ufw', 'crowdsec', 'fail2ban', 'aide', 'caddy', 'docker', 'sshd', 'secret'):
        assert product not in text.lower()
    assert 'Platform check' in text


def test_every_health_check_is_classified_for_screens():
    from boxmunge.commands.health_cmd import _checks
    unclassified = [name for name, _ in _checks(BoxPaths(root=Path('/nonexistent'))) if name not in wall_views.LABEL_OF]
    assert not unclassified, f'Add these health checks to wall_views.CHECK_LABELS: {unclassified}'
    assert all(name in {n for n, _ in _checks(BoxPaths(root=Path('/nonexistent')))} for name in wall_views.LABEL_OF), 'stale label entry'


def test_shared_labels_merge_to_the_worst_status():
    rows = [{'name': 'ufw', 'status': 'ok'}, {'name': 'crowdsec-firewall', 'status': 'error'}, {'name': 'crowdsec-bouncer', 'status': 'warn'},
            {'name': 'aide', 'status': 'skip'}, {'name': 'x', 'status': 'ok'}, {'name': 'y', 'status': 'warn'}]
    result = wall_views.project('health.get', {'healthy': False, 'exit_code': 1, 'checks': rows})['checks']
    assert result == [{'name': 'Firewall', 'status': 'error', 'reason': G}, {'name': 'File integrity', 'status': 'skip'},
                      {'name': 'Platform check', 'status': 'warn', 'reason': G}]


def test_health_labels_are_merged_before_the_cap_so_a_late_failure_still_shows():
    rows = [{'name': 'docker', 'status': 'ok'}] * 60 + [{'name': 'ufw', 'status': 'error'}]
    result = wall_views.project('health.get', {'checks': rows})['checks']
    assert {'name': 'Firewall', 'status': 'error', 'reason': G} in result and len(result) <= 50


def test_unknown_or_missing_status_needs_attention_when_merging():
    # Same rule as the dashboard's checkTone: never passing, warn unless it is a failure word.
    rows = [{'name': 'ufw', 'status': 'ok'}, {'name': 'crowdsec-bouncer'}, {'name': 'crowdsec-firewall', 'status': 'weird'}]
    assert wall_views.project('health.get', {'checks': rows})['checks'] == [{'name': 'Firewall', 'status': 'warn', 'reason': G}]


def test_failure_words_and_a_real_error_are_never_masked_by_an_unknown_status():
    rows = [{'name': 'ufw', 'status': 'weird'}, {'name': 'crowdsec-bouncer', 'status': 'error'}, {'name': 'crowdsec-firewall'}]
    assert wall_views.project('health.get', {'checks': rows})['checks'] == [{'name': 'Firewall', 'status': 'error', 'reason': G}]
    for word in ('fail', 'failed', 'critical'):
        rows = [{'name': 'ufw', 'status': 'ok'}, {'name': 'crowdsec-bouncer', 'status': word}]
        assert wall_views.project('health.get', {'checks': rows})['checks'] == [{'name': 'Firewall', 'status': 'error', 'reason': G}]


def test_non_string_status_or_name_warns_instead_of_breaking_the_view():
    rows = [{'name': 'ufw', 'status': ['ok']}, {'name': ['odd'], 'status': {'x': 1}}]
    checks = wall_views.project('health.get', {'checks': rows})['checks']
    assert checks == [{'name': 'Firewall', 'status': 'warn', 'reason': G}, {'name': wall_views.GENERIC_CHECK, 'status': 'warn', 'reason': G}]


UNSET_ALERTS = ('Pushover is not configured (pushover.user_key, pushover.app_token missing), so nothing on this box '
                'can alert you. Set user_key and app_token under `pushover:` in /opt/boxmunge/config/boxmunge.yml')
PRERELEASE = ('this box runs the pre-release 0.13.5-rc.4, so it gets no automatic updates (security fixes included) '
              'until it moves to the final: `upgrade --target 0.13.5` once 0.13.5 is out')


def test_setup_gaps_are_left_off_status_screens():
    # VM gate: "Pushover not configured" showed as "Background jobs: Warning / No detail given." A setup gap is
    # no fault, so a screen leaves it out rather than painting a tile as a warning.
    rows = [{'name': 'jobs-runner', 'status': 'ok'}, {'name': 'alerts', 'status': 'warn', 'detail': UNSET_ALERTS},
            {'name': 'platform-updates', 'status': 'warn', 'detail': PRERELEASE}, {'name': 'offsite-backup', 'status': 'warn', 'detail': 'No off-site backup is set up: backups stay on this box only.'}]
    checks = wall_views.project('health.get', {'checks': rows})['checks']
    assert checks == [{'name': 'Background jobs', 'status': 'ok'}]
    assert 'pushover' not in json.dumps(checks).lower()


def test_wrong_alert_settings_and_other_update_warnings_still_warn_on_screens():
    rows = [{'name': 'alerts', 'status': 'warn', 'detail': 'no alert can be sent until this is corrected: pushover: not a mapping'},
            {'name': 'platform-updates', 'status': 'warn', 'detail': 'auto-update is off'},
            {'name': 'offsite-backup', 'status': 'error', 'detail': 'upload failed'}]
    checks = wall_views.project('health.get', {'checks': rows})['checks']
    assert {'name': 'Alerts', 'status': 'warn', 'reason': 'Alerts cannot be sent yet.'} in checks
    assert {'name': 'Updates', 'status': 'warn', 'reason': G} in checks
    assert {'name': 'Backups', 'status': 'error', 'reason': G} in checks
    # A status screen's viewer may have no dashboard, so the generic reason points nowhere.
    assert G == 'Needs attention.'


def test_only_the_offsite_setup_wording_is_setup():
    unset = {'name': 'offsite-backup', 'status': 'warn', 'detail': 'No off-site backup is set up: backups stay on this box only.'}
    failing = {'name': 'offsite-backup', 'status': 'warn', 'detail': 'off-site sync failing since 2026-12-19'}
    assert wall_views.is_setup(unset) and not wall_views.is_setup(failing)
    assert not wall_views.is_setup({'name': 'offsite-backup', 'status': 'warn'})
