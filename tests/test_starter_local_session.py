# SPDX-License-Identifier: Apache-2.0
"""Local sign-out is an explicit fake and never handles installed gate traffic."""
import io
import json
from email.message import Message
from types import SimpleNamespace

from plugins.local_session import local_session


def handler(method='GET', token=None):
    headers = Message()
    headers['Host'] = '127.0.0.1:47479'
    headers['Origin'] = 'http://127.0.0.1:47479'
    headers['Sec-Fetch-Site'] = 'same-origin'
    if token:
        headers['X-CSRF-Token'] = token
        headers['Cookie'] = f'boxmunge-local-csrf={token}'
    result = []
    return SimpleNamespace(server=SimpleNamespace(fixture_controls=True, origin='http://127.0.0.1:47479'),
        path='/__boxmunge/csrf' if method == 'GET' else '/__boxmunge/logout', headers=headers,
        _allowed=lambda: True, _send=lambda *args, **kwargs: result.append((args, kwargs)),
        _json=lambda *args: result.append(args), result=result, rfile=io.BytesIO())


def test_fake_csrf_logout_is_single_use_and_same_origin():
    read = handler()
    assert local_session(read, 'GET')
    response = read.result[-1][0]
    token = json.loads(response[1])['csrf']
    assert json.loads(response[1])['test_mode'] is True
    post = handler('POST', token)
    post.server = read.server
    assert local_session(post, 'POST')
    assert post.result[-1][0][0] == 200
    assert local_session(post, 'POST')
    assert post.result[-1][0] == 403
    wrong = handler('POST', token)
    wrong.headers.replace_header('Origin', 'http://outside.test')
    assert local_session(wrong, 'POST')
    assert wrong.result[-1][0] == 403


def test_installed_origin_never_uses_fake_logout():
    request = handler()
    request.server.fixture_controls = False
    assert local_session(request, 'GET') is False
    assert not request.result


def test_project_jobs_are_scoped_before_limiting():
    from plugins.routes import route_api
    assert route_api('/api/jobs?project=shop') == ('jobs.list', {'project': 'shop', 'limit': 12})
    assert route_api('/api/jobs') == ('jobs.list', {'limit': 12})
    import pytest
    for path in ['/api/jobs?project=shop&project=other', '/api/jobs?limit=1000', '/api/jobs?project=../other']:
        with pytest.raises(ValueError):
            route_api(path)


def test_traffic_and_shield_read_routes():
    import pytest
    from plugins.routes import route_api
    assert route_api('/api/traffic') == ('traffic.get', {})
    assert route_api('/api/traffic?project=shop') == ('traffic.get', {'project': 'shop'})
    assert route_api('/api/shield') == ('shield.get', {})
    assert route_api('/api/schedule') == ('schedule.get', {})
    for path in ['/api/shield?project=shop', '/api/traffic?limit=5', '/api/traffic?project=../x']:
        with pytest.raises(ValueError):
            route_api(path)


def test_usage_read_route_needs_one_known_window():
    import pytest
    from plugins.routes import route_api
    for window in ('24h', '7d', '30d'):
        assert route_api(f'/api/usage?window={window}') == ('usage.get', {'window': window})
    for path in ['/api/usage', '/api/usage?window=1h', '/api/usage?window=', '/api/usage?window=24h&window=7d',
                 '/api/usage?window=24h&project=shop', '/api/usage?window=24H']:
        with pytest.raises(ValueError):
            route_api(path)


def test_metrics_read_route_takes_numeric_cursors_only():
    from plugins.routes import route_api
    assert route_api('/api/metrics') == ('metrics.get', {})
    assert route_api('/api/metrics?project=shop&after=7&limit=150') == (
        'metrics.get', {'project': 'shop', 'after': 7, 'limit': 150})
    import pytest
    assert route_api('/api/metrics?after=1797618120') == ('metrics.get', {'after': 1797618120})
    for path in ['/api/metrics?after=-1', '/api/metrics?limit=1e3', '/api/metrics?id=x',
                 '/api/metrics?after=9007199254740992', '/api/metrics?limit=451']:
        with pytest.raises(ValueError):
            route_api(path)


def test_job_detail_has_a_fixed_read_route():
    from plugins.routes import route_api
    assert route_api('/api/job?id=01ARZ3NDEKTSV4RRFFQ69G5FAV') == ('job.get', {'id': '01ARZ3NDEKTSV4RRFFQ69G5FAV'})
