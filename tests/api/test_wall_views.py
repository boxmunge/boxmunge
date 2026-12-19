# SPDX-License-Identifier: Apache-2.0
"""Status screen projections construct fresh closed objects."""
import json

import pytest

from plugins import wall_views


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
        'quarantine': {'reason': 'secret'}, 'backup_available': True, 'git_manifest': 'secret', 'failure_reason': 'secret'})
    assert result == {'project': 'shop', 'lifecycle': 'running', 'health': {'status': 'ok', 'last_check': 'date'},
                      'deploy': {'deployed_at': 'date'}, 'paused': {'paused_at': 'time'}, 'quarantine': True, 'backup_available': True}
    assert wall_views.project('backups.list', {'project': 'shop', 'snapshots': [{'name': 'secret', 'kind': 'data', 'taken_at': 'date', 'size': 1, 'status': 'signed'}]}) == {
        'snapshots': [{'kind': 'data', 'taken_at': 'date', 'size': 1, 'status': 'signed'}]}


def test_status_and_health_expose_no_freeform_detail():
    result = wall_views.project('status.get', {'projects': [{'project': 'shop', 'status': 'running', 'last_check': 'date', 'deployed_at': 'date', 'error': 'secret',
                                              'quarantine': {'explanation': 'secret'}, 'supply_chain': {'trusted': 3, 'reason': 'secret'}}]})
    assert 'secret' not in json.dumps(result)
    assert result['projects'][0]['status'] == 'running'
    assert result['projects'][0]['project'] == 'shop'
    health = wall_views.project('health.get', {'healthy': False, 'exit_code': 1, 'checks': [{'name': 'disk', 'status': 'error', 'detail': 'secret'}]})
    assert health == {'healthy': False, 'exit_code': 1, 'checks': [{'name': 'disk', 'status': 'error'}]}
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
    ('jobs.list', 'jobs'), ('status.get', 'projects'), ('health.get', 'checks'),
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
