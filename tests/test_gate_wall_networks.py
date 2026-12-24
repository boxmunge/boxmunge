# SPDX-License-Identifier: Apache-2.0
"""The gate hands apid Caddy's client address for screen checks and pairing, and
explains a network-limited screen on the display without unpairing it."""
import re

import pytest

from gate import client
from gate.app import Gate
from boxmunge.ui_caddy import generate
from tests.test_gate_walls import EXPIRES, SECRET, TOKEN, headers

OK = {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': EXPIRES}


def network_gate(allowed=('81.187.83.20',)):
    calls = []
    def apid(operation, params):
        calls.append((operation, params.get('address')))
        if params.get('address') not in allowed:
            raise client.ScreenNetworkRefused('This status screen is limited to other networks.')
        return {'session': SECRET} if operation == 'wall.exchange' else dict(OK)
    return Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g'*32, TOKEN), calls


def with_address(h, *values):
    for value in values:
        h['X-Real-IP'] = value
    return h


@pytest.mark.parametrize('address', ['81.187.83.20', '2001:db8:5::7', '::ffff:81.187.83.20'])
def test_check_carries_caddy_client_address(address):
    gate, calls = network_gate(allowed=(address,))
    assert gate.handle('GET', '/forward-auth', with_address(headers(), address), b'')[0] == 200
    assert calls == [('wall.check', address)]


def test_forwarded_for_is_never_the_client_address():
    # Behind a CDN, Caddy's {client_ip} is the visitor only through trusted_proxies;
    # a client-sent X-Forwarded-For must not stand in for it.
    gate, calls = network_gate()
    h = headers()
    h['X-Forwarded-For'] = '81.187.83.20'
    status, response, body = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 403 and calls == [('wall.check', '')]
    assert 'Set-Cookie' not in response


def test_repeated_real_ip_is_no_address():
    gate, calls = network_gate()
    assert gate.handle('GET', '/forward-auth', with_address(headers(), '81.187.83.20', '81.187.83.20'), b'')[0] == 403
    assert calls == [('wall.check', '')]


def test_refused_screen_keeps_its_pairing_and_says_why():
    gate, _ = network_gate()
    status, response, body = gate.handle('GET', '/forward-auth', with_address(headers(), '198.51.100.7'), b'')
    assert status == 403 and 'Set-Cookie' not in response
    assert response['Content-Type'] == 'text/html; charset=utf-8'
    assert b'limited to other networks' in body and b'reaches the box from 198.51.100.7.' in body
    assert b'<meta http-equiv="refresh" content="60">' in body and b'<a' not in body and b'<script' not in body


def test_refusal_page_escapes_an_unreadable_address():
    gate, _ = network_gate()
    _, _, body = gate.handle('GET', '/forward-auth', with_address(headers(), '<b>1.2.3.4</b>'), b'')
    assert b'<b>' not in body and b'could not read' in body


def test_screen_check_reuse_is_per_address():
    gate, calls = network_gate()
    assert gate.handle('GET', '/forward-auth', with_address(headers(), '81.187.83.20'), b'')[0] == 200
    assert gate.handle('GET', '/forward-auth', with_address(headers(), '81.187.83.20'), b'')[0] == 200
    assert gate.handle('GET', '/forward-auth', with_address(headers(), '198.51.100.7'), b'')[0] == 403
    assert calls == [('wall.check', '81.187.83.20'), ('wall.check', '198.51.100.7')], 'a success from one address is not reused for another'


def test_pairing_from_another_network_leaves_the_link_unused():
    gate, calls = network_gate()
    h = with_address(headers(), '198.51.100.7')
    status, response, body = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', h, b'')
    assert status == 403 and 'Set-Cookie' not in response
    assert b'The link was not used' in body and b'refresh' not in body
    status, response, _ = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD',
                                      with_address(headers(), '81.187.83.20'), b'')
    assert status == 200 and '__Host-boxmunge-wall=' in response['Set-Cookie']
    assert calls == [('wall.exchange', '198.51.100.7'), ('wall.exchange', '81.187.83.20')]


def test_client_maps_only_the_screen_network_reason(monkeypatch):
    import json
    bodies = []
    class Response:
        status = 403
        def read(self, _):
            return bodies.pop(0)
    class Connection:
        def __init__(self, _):
            pass
        def request(self, *_args, **_kwargs):
            pass
        def getresponse(self):
            return Response()
        def close(self):
            pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    apid = client.Apid('/unused')
    error = {'code': 'forbidden', 'message': 'limited', 'details': {'reason': 'screen_network'}}
    bodies.append(json.dumps({'ok': False, 'error': error}).encode())
    with pytest.raises(client.ScreenNetworkRefused):
        apid('wall.check', {})
    bodies.append(json.dumps({'ok': False, 'error': {**error, 'details': None}}).encode())
    with pytest.raises(ValueError) as plain:
        apid('wall.check', {})
    assert not isinstance(plain.value, client.ScreenNetworkRefused)


def test_caddy_sends_client_ip_on_every_gate_route():
    text = generate('auth.example.com', {'ui.example.com': 'dashboard'}, TOKEN, {})
    site = text[text.index('ui.example.com {'):]
    pairing = site[site.index('handle /__boxmunge/*'):site.index('handle {')]
    forward = site[site.index('forward_auth'):site.index('log_skip')]
    for block in (pairing, forward):
        assert 'header_up X-Real-IP {client_ip}' in block
    assert 'X-Forwarded-For' not in text
    import inspect
    from gate import security
    assert not re.search(r"X-Forwarded-For'\)|get\(.X-Forwarded-For", inspect.getsource(security))


def test_behind_a_cdn_client_ip_is_the_visitor_only_through_trusted_proxies():
    # {client_ip} reads the CDN's visitor header only from the CDN's own ranges
    # (trusted_proxies_strict); without the cdn block it is the CDN edge, which a
    # limit naming the display's network refuses: fail closed.
    from boxmunge.cdn_trust import CdnTrust, trust_region
    lines = trust_region(CdnTrust(('198.51.100.0/24',), 'X-Client-IP'))
    assert '        trusted_proxies static 198.51.100.0/24' in lines
    assert '        trusted_proxies_strict' in lines and '        client_ip_headers X-Client-IP' in lines
    assert not any('client_ip_headers' in line for line in trust_region(None))


def test_only_a_decision_on_access_may_take_longer_than_the_usual_limit(monkeypatch):
    limits = []

    class Connection(client.UnixConnection):
        def connect(self):
            limits.append(self.timeout)
            raise OSError("stop")
    monkeypatch.setattr(client, "UnixConnection", Connection)
    for operation in ("access.approve.complete", "login.start"):
        with pytest.raises(OSError, match="stop"):
            client.Apid("/unused")(operation, {})
    assert limits == [client.ACCESS_TIMEOUT, client.APID_TIMEOUT] and client.ACCESS_TIMEOUT > 45


def test_only_the_list_of_requests_for_access_may_be_longer_than_the_usual_reply(monkeypatch):
    class Response:
        status = 200

        def read(self, most):
            return b'{"ok": true, "data": "' + b"x" * (most - 30) + b'"}' if most > client.REPLY_MAX + 1 else b"x" * most
    monkeypatch.setattr(client.UnixConnection, "request", lambda *a, **k: None)
    monkeypatch.setattr(client.UnixConnection, "getresponse", lambda self: Response())
    assert len(client.Apid("/unused")("access.list", {})) > client.REPLY_MAX
    with pytest.raises(ValueError, match="too large"):
        client.Apid("/unused")("login.start", {})
