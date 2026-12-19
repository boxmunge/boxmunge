# SPDX-License-Identifier: Apache-2.0
"""Owner read capacity, aborted owner reads, cheap screen reads and gate wording."""
import socket
from email.message import Message

import pytest

from plugins import dev_server, wall_api
from plugins.wall_guard import WallReader
from tests.test_wall_api import HEADERS, Reader, document, decoded
from tests.test_wall_guard import make_handler


def test_owner_reads_keep_two_lanes_and_controls_keep_one():
    assert dev_server.READ_LANE == 2 and dev_server.CONTROL_LANE == 1 and dev_server.WALL_LANE == 1
    assert dev_server.READ_LANE + dev_server.CONTROL_LANE + dev_server.WALL_LANE == dev_server.HOST_REQUESTS


def test_cached_screen_read_does_not_take_the_wall_lane(tmp_path, monkeypatch):
    h = make_handler('/api/wall/panel/cpu')
    h.connection, _browser = socket.socketpair()
    calls = []
    monkeypatch.setattr(dev_server, 'relay_api', lambda *a, **k: calls.append(1) or
                        (200, {'ok': True, 'data': {'json': '{"count":3}'}}))
    h.server.api_socket = 'unused'
    fixture = Reader(tmp_path)
    fixture.save(document())
    h.server.assets, h.server.layout_overrides = fixture.assets, fixture.overrides
    reader = WallReader(h)
    decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))
    assert len(calls) == 1
    held = h.server.budget.lanes['wall']
    assert held.acquire(False)  # the lane is now fully taken by another screen
    try:
        decoded(wall_api.serve('/api/wall/panel/cpu', '', HEADERS, reader))
    finally:
        held.release()
    assert len(calls) == 1
    assert h.server.budget.wall_backlog.acquire(False)


def test_aborted_owner_read_frees_its_slots_without_reaching_apid(monkeypatch):
    h = make_handler('/api/status', screen=False)
    server_side, browser = socket.socketpair()
    h.connection = server_side
    reached = []
    monkeypatch.setattr(dev_server, 'relay_api', lambda *a, **k: reached.append(1) or (200, {'ok': True}))
    h.server.api_socket = 'unused'
    assert h._request_api('GET', '/v1/status', lane='read')[0] == 200  # open and waiting: served
    browser.close()
    with pytest.raises(dev_server.Busy, match='closed this request'):
        h._request_api('GET', '/v1/status', lane='read')
    assert len(reached) == 1
    budget = h.server.budget
    assert all(budget.backlog.acquire(False) for _ in range(dev_server.READ_BACKLOG))
    assert all(budget.lanes['read'].acquire(False) for _ in range(dev_server.READ_LANE))


def gate_with(error):
    from gate.app import Gate
    def apid(operation, params):
        raise error
    return Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g' * 32, 'a' * 64)


def forward_headers(cookie):
    values = Message()
    for key, value in [('Host', 'ui.example.com'), ('X-Gate-Proxy', 'a' * 64), ('Cookie', cookie),
                       ('X-Forwarded-Uri', '/'), ('X-Forwarded-Method', 'GET')]:
        values[key] = value
    return values


REINSTALL = 'The dashboard is being reinstalled. This status screen retries shortly.'


def test_gate_passes_apids_unavailable_message_for_screens_and_owners():
    from gate.client import ApidRefused
    from gate.security import wall_cookie
    screen = wall_cookie(b'g' * 32, 'ui.example.com', 's' * 43).split(';', 1)[0]
    for cookie in (screen, '__Host-boxmunge-session=' + 's' * 43):
        status, _, body = gate_with(ApidRefused(REINSTALL)).handle('GET', '/forward-auth', forward_headers(cookie), b'')
        assert (status, body) == (503, REINSTALL.encode())
    status, _, body = gate_with(OSError('[Errno 111] Connection refused')).handle(
        'GET', '/forward-auth', forward_headers(screen), b'')
    assert status == 503 and body.startswith(b'The gate cannot reach apid.')


def test_screen_check_is_reused_briefly_then_asks_apid_again(monkeypatch):
    import gate.app as gate_app
    from gate.app import Gate
    from gate.security import wall_cookie
    calls = []
    ended = []
    def apid(operation, params):
        calls.append(operation)
        if ended:
            raise ValueError('ended')
        return {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': '2030-06-17T12:34:56Z'}
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g' * 32, 'a' * 64)
    clock = [1000.0]
    monkeypatch.setattr(gate_app.time, 'monotonic', lambda: clock[0])
    cookie = wall_cookie(b'g' * 32, 'ui.example.com', 's' * 43).split(';', 1)[0]
    def request():
        values = forward_headers(cookie)
        values.replace_header('X-Forwarded-Uri', '/wall/theme/fonts/f0.woff2')
        return gate.handle('GET', '/forward-auth', values, b'')[0]
    assert [request() for _ in range(6)] == [200] * 6
    assert calls == ['wall.check']
    ended.append(1)
    assert request() == 200 and calls == ['wall.check']  # still inside the reuse window
    clock[0] += gate_app.SCREEN_CHECK_TTL + 0.1
    assert request() == 401 and calls == ['wall.check', 'wall.check']  # revocation lands after at most the window
    assert request() == 401 and len(calls) == 3  # failures are never reused


def test_slow_app_reads_never_hold_every_read_lane():
    budget = dev_server.Budget()
    with budget.lane('app'):
        # a second app read waits for the app slot without taking the second read lane...
        assert not budget.app_reads.acquire(False)
        # ...so a fast owner read still has a lane immediately
        with budget.lane('read'):
            pass
    assert budget.app_reads.acquire(False) and budget.lanes['read'].acquire(False)
    budget.app_reads.release(); budget.lanes['read'].release()
    assert all(budget.backlog.acquire(False) for _ in range(dev_server.READ_BACKLOG))
