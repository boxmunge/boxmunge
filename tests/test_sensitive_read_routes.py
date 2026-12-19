# SPDX-License-Identifier: Apache-2.0
"""The browser adapter's sensitive-read routes: tight queries, the gate's proof forwarded."""
from email.message import Message
from types import SimpleNamespace

import pytest

from plugins import dev_server as dev
from plugins.routes import route_api, security_view_route
from plugins.wall_guard import refuse_non_screen

APPROVAL = '01ARZ3NDEKTSV4RRFFQ69G5FAV'


def test_logs_route_validates_project_service_and_tail():
    assert route_api('/api/logs?project=shop') == ('project.logs', {'project': 'shop'})
    assert route_api('/api/logs?project=shop&service=web.1&tail=200') == (
        'project.logs', {'project': 'shop', 'service': 'web.1', 'tail': 200})
    assert route_api('/api/security?project=shop') == ('security.project', {'project': 'shop'})


@pytest.mark.parametrize('target', [
    '/api/logs', '/api/logs?service=web', '/api/logs?project=../x', '/api/logs?project=shop&project=x',
    '/api/logs?project=shop&tail=0', '/api/logs?project=shop&tail=1001', '/api/logs?project=shop&tail=-1',
    '/api/logs?project=shop&service=-web', '/api/logs?project=shop&service=a/b', '/api/logs?project=shop&since=1h',
    '/api/logs?project=shop&approval_id=' + APPROVAL, '/api/security?project=shop&approval_id=' + APPROVAL,
])
def test_logs_and_cve_routes_refuse_anything_else(target):
    with pytest.raises(ValueError):
        route_api(target)


def test_security_views_use_the_session_or_a_passkey_approval():
    assert security_view_route('/api/security/sessions') == ('POST', '/v1/security/sessions', {})
    assert security_view_route('/api/security/audit?limit=20&cursor=abc') == (
        'POST', '/v1/security/audit?limit=20&cursor=abc', {})
    assert security_view_route('/api/security/sessions?approval_id=' + APPROVAL) == (
        'GET', '/v1/security/sessions?approval_id=' + APPROVAL, None)


@pytest.mark.parametrize('target', [
    '/api/security/keys', '/api/security/sessions?limit=5', '/api/security/shield?cursor=a',
    '/api/security/audit?limit=0', '/api/security/audit?limit=201', '/api/security/audit?limit=1&limit=2',
    '/api/security/audit?cursor=', '/api/security/audit?cursor=' + 'a' * 513, '/api/security/audit?session_proof=x',
    '/api/security/sessions?approval_id=nope',
])
def test_security_views_refuse_other_fields(target):
    with pytest.raises(ValueError):
        security_view_route(target)


def handler(target, proofs=('body.mac',)):
    headers = Message()
    headers['Host'] = '127.0.0.1:47601'
    for value in proofs:
        headers['X-Boxmunge-Session-Proof'] = value
    instance = dev.Handler.__new__(dev.Handler)
    instance.path, instance.headers, instance.command = target, headers, 'GET'
    instance.server = SimpleNamespace(host='127.0.0.1:47601', origin='http://127.0.0.1:47601',
                                      production=True, fixture_controls=False)
    calls = []
    instance._relay = lambda method, api_target, params=None, **kwargs: calls.append((method, api_target, params, kwargs))
    instance._json = lambda status, document: calls.append((status, document))
    return instance, calls


@pytest.mark.parametrize('target,expected', [
    ('/api/logs?project=shop&tail=5', ('POST', '/v1/actions/project.logs', {'project': 'shop', 'tail': 5},
                                       {'lane': 'read', 'proof': 'body.mac'})),
    ('/api/security?project=shop', ('POST', '/v1/actions/security.project', {'project': 'shop'},
                                    {'lane': 'read', 'proof': 'body.mac'})),
    ('/api/status', ('POST', '/v1/actions/status.get', {}, {'lane': 'read', 'proof': None})),
    ('/api/security/audit?limit=3', ('POST', '/v1/security/audit?limit=3', None,
                                     {'lane': 'read', 'document': {'session_proof': 'body.mac'}})),
    ('/api/security/passkeys?approval_id=' + APPROVAL, ('GET', '/v1/security/passkeys?approval_id=' + APPROVAL,
                                                        None, {'lane': 'read', 'document': None})),
])
def test_adapter_forwards_the_proof_only_to_session_reads(target, expected):
    instance, calls = handler(target)
    instance._owner_GET()
    assert calls == [expected]


def test_missing_proof_reaches_apid_as_a_sign_in_refusal_and_duplicates_are_refused():
    instance, calls = handler('/api/security/sessions', proofs=())
    instance._owner_GET()
    assert calls == [('POST', '/v1/security/sessions', None, {'lane': 'read', 'document': {}})]
    instance, calls = handler('/api/logs?project=shop', proofs=('a.b', 'c.d'))
    instance._owner_GET()
    assert calls[0][0] == 400


@pytest.mark.parametrize('path', ['/api/logs?project=shop', '/api/security?project=shop',
                                  '/api/security/sessions', '/api/security/audit?limit=5'])
def test_status_screens_never_reach_sensitive_reads(path):
    assert refuse_non_screen(path, 'GET')[0] == 403
