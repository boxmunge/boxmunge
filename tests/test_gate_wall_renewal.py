# SPDX-License-Identifier: Apache-2.0
"""Screen cookies renew before their browser lifetime ends."""
import pytest

from gate import security
from boxmunge.ui_caddy import generate
from tests.test_gate_walls import EXPIRES, SECRET, TOKEN, headers, setup_gate

DAY = 86400


def screen_headers(monkeypatch, remaining, uri='/wall/'):
    now = 2_000_000_000
    monkeypatch.setattr(security.time, 'time', lambda: now)
    result = headers(uri)
    del result['Cookie']
    result['Cookie'] = security.wall_cookie(b'g'*32, 'ui.example.com', SECRET,
                                          now=now-(400*DAY-remaining)).split(';', 1)[0]
    return result


@pytest.mark.parametrize('remaining,refresh', [(30*DAY+1, False), (30*DAY, False), (30*DAY-1, True), (1, True)])
@pytest.mark.parametrize('uri', ['/wall/', '/api/wall/layout', '/'])
def test_refresh_threshold(monkeypatch, remaining, refresh, uri):
    h = screen_headers(monkeypatch, remaining, uri)
    gate, calls = setup_gate()
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == (303 if uri == '/' else 200)
    assert ('Set-Cookie' in response) is refresh
    if refresh:
        assert 'Max-Age=34560000' in response['Set-Cookie']
        h.replace_header('Cookie', response['Set-Cookie'].split(';', 1)[0])
        assert 'Set-Cookie' not in gate.handle('GET', '/forward-auth', h, b'')[1]
    assert calls and set(calls) == {'wall.check'}


def test_renewal_passes_only_bearer_to_apid(monkeypatch):
    h = screen_headers(monkeypatch, 1)
    gate, _ = setup_gate()
    def apid(operation, params):
        assert params == {'host': 'ui.example.com', 'session': SECRET, 'address': ''}
        return {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': EXPIRES}
    gate._apid = apid
    assert gate.handle('GET', '/forward-auth', h, b'')[0] == 200


def test_ended_screen_clears_even_when_due_for_refresh(monkeypatch):
    h = screen_headers(monkeypatch, 1)
    gate, _ = setup_gate(ValueError('ended'))
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 401
    assert 'Max-Age=0' in response['Set-Cookie'] and SECRET not in response['Set-Cookie']


def test_bare_cookie_is_invalid():
    gate, calls = setup_gate()
    h = headers()
    h.replace_header('Cookie', security.WALL_COOKIE+'='+SECRET)
    status, response, body = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 401 and 'Max-Age=0' in response['Set-Cookie'] and not calls
    assert b'This status screen is not valid.' in body


def test_rotated_proof_key_explains_pairing_again():
    gate, calls = setup_gate()
    h = headers()
    gate.proof_key = b'n'*32
    status, response, body = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 401 and 'Max-Age=0' in response['Set-Cookie'] and not calls
    assert b'This status screen needs to be paired again' in body
    assert b'owner' in body and b'new status screen link' in body
    assert b'turned off by the owner' not in body


def test_screen_capacity_cannot_starve_owner_checks(monkeypatch):
    from contextlib import ExitStack
    from gate.app import UpstreamBusy
    monkeypatch.setattr('gate.app.APID_SLOT_WAIT', .01)
    gate, calls = setup_gate()
    with ExitStack() as held:
        for _ in range(4):
            assert gate.wall_slots.acquire(blocking=False)
            held.callback(gate.wall_slots.release)
        with pytest.raises(UpstreamBusy, match='capacity'):
            gate._apid('wall.check', {})
        assert gate.handle('GET', '/forward-auth', headers('/api/layouts', owner=True), b'')[0] == 200
        assert calls == ['session.check']
    assert gate._apid('wall.check', {})['plugin'] == 'dashboard'


@pytest.mark.parametrize('change', ['signature', 'expired', 'host'])
def test_invalid_cookie_envelope_is_ended(monkeypatch, change):
    h = screen_headers(monkeypatch, -1 if change == 'expired' else DAY)
    if change == 'signature':
        h.replace_header('Cookie', h['Cookie'][:-1]+('a' if h['Cookie'][-1] != 'a' else 'b'))
    elif change == 'host':
        h.replace_header('Cookie', security.wall_cookie(b'g'*32, 'other.example.com', SECRET).split(';', 1)[0])
    gate, calls = setup_gate()
    status, response, _ = gate.handle('GET', '/forward-auth', h, b'')
    assert status == 401 and 'Max-Age=0' in response['Set-Cookie'] and not calls


def test_caddy_delivers_only_gate_cookie_to_browser():
    config = generate('auth.example.com', {'ui.example.com': 'dashboard'}, TOKEN, {})
    assert 'request_header -X-Boxmunge-Wall-Cookie' in config
    assert 'Set-Cookie>X-Boxmunge-Wall-Cookie' in config
    assert 'header @wall_cookie +Set-Cookie {http.request.header.X-Boxmunge-Wall-Cookie}' in config
    assert 'header_up -X-Boxmunge-Wall-Cookie' in config
    assert 'header_up -X-Boxmunge-Wall\n' not in config
    assert 'header_up -X-Boxmunge-Wall-Expires' not in config
    assert 'header_up -Cookie' in config
    assert 'header_down -Set-Cookie' in config
