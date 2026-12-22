# SPDX-License-Identifier: Apache-2.0
"""Pairing retries preserve a valid screen and refusals carry their actual MIME type."""
import io
from types import SimpleNamespace

import pytest

from gate import security
from gate.app import Handler
from tests.test_gate_walls import EXPIRES, SECRET, headers, setup_gate


@pytest.mark.parametrize('reason', ['used', 'stale', 'unknown'])
@pytest.mark.parametrize('cookie_state', ['valid', 'missing', 'invalid', 'ended'])
def test_pairing_retry_preserves_valid_screen(reason, cookie_state):
    gate, calls = setup_gate()

    def apid(operation, params):
        calls.append(operation)
        if operation == 'wall.exchange':
            raise ValueError(reason)
        assert operation == 'wall.check'
        assert params == {'host': 'ui.example.com', 'session': SECRET, 'address': ''}
        if cookie_state == 'ended':
            raise ValueError('ended')
        return {'plugin': 'dashboard', 'layout': 'office', 'project': None, 'expires': EXPIRES}

    gate._apid = apid
    h = headers()
    if cookie_state == 'missing':
        del h['Cookie']
    elif cookie_state == 'invalid':
        h.replace_header('Cookie', security.WALL_COOKIE+'=invalid')
    status, response, body = gate.handle('GET', '/__boxmunge/wall?code=ABCD-ABCD-ABCD', h, b'')
    assert 'Set-Cookie' not in response
    assert response['Content-Type'] == 'text/html; charset=utf-8'
    assert b'turned off by the owner' not in body
    if cookie_state == 'valid':
        assert status == 200 and b'/__boxmunge/wall/session.js' in body
        assert calls == ['wall.exchange', 'wall.check']
        status, _, script = gate.handle('GET', '/__boxmunge/wall/session.js', h, b'')
        assert status == 200 and b'location.replace("/wall/")' in script
    else:
        assert status == 401
        assert b'This pairing link has been used.' in body and b'Ask the owner to create a new status screen' in body


def serve(gate, target, h):
    handler = Handler.__new__(Handler)
    handler.server = SimpleNamespace(gate=gate, forward_only=False)
    handler.command, handler.path, handler.headers = 'GET', target, h
    handler.rfile, handler.wfile = io.BytesIO(), io.BytesIO()
    sent = {}
    handler.send_response = lambda status: sent.update(status=status)
    handler.send_header = lambda key, value: sent.update({key: value})
    handler.end_headers = lambda: None
    handler._serve()
    return sent, handler.wfile.getvalue()


@pytest.mark.parametrize('case', ['owner_on_screen_route', 'wall_route', 'cross_origin', 'signed_out', 'unknown_page', 'unavailable'])
def test_plain_text_refusal_content_type(case):
    gate, _ = setup_gate(OSError('offline') if case == 'unavailable' else None)
    target, h = '/forward-auth', headers('/api/layouts' if case == 'wall_route' else '/wall/')
    if case == 'owner_on_screen_route':
        h.replace_header('Cookie', '__Host-boxmunge-session='+SECRET)
    elif case == 'cross_origin':
        h['Origin'] = 'https://other.example.com'
    elif case == 'signed_out':
        del h['Cookie']
    elif case == 'unknown_page':
        target = '/missing'
    sent, body = serve(gate, target, h)
    assert sent['status'] >= 400 and body
    assert sent['Content-Type'] == 'text/plain; charset=utf-8'


def test_json_error_keeps_json_content_type():
    gate, _ = setup_gate()
    h = headers()
    h['Content-Length'] = 'invalid'
    sent, body = serve(gate, '/forward-auth', h)
    assert sent['status'] == 400 and body.startswith(b'{"error":')
    assert sent['Content-Type'] == 'application/json'


def test_ended_page_keeps_html_content_type():
    gate, _ = setup_gate(ValueError('ended'))
    sent, body = serve(gate, '/forward-auth', headers())
    assert sent['status'] == 401 and b'<html' in body
    assert sent['Content-Type'] == 'text/html; charset=utf-8'
