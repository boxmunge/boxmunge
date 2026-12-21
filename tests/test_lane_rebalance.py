# SPDX-License-Identifier: Apache-2.0
"""Owner read capacity, aborted owner reads, cheap screen reads and gate wording."""
import socket
import threading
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


def test_gate_keeps_the_screen_cookie_while_the_dashboard_is_off():
    from gate.client import ApidRefused
    from gate.security import wall_cookie
    off = 'The dashboard is switched off. The owner can switch it on again with `ui enable`.'
    screen = wall_cookie(b'g' * 32, 'ui.example.com', 's' * 43).split(';', 1)[0]
    status, headers, body = gate_with(ApidRefused(off)).handle('GET', '/forward-auth', forward_headers(screen), b'')
    assert (status, body) == (503, off.encode())
    assert not any(key.lower() == 'set-cookie' for key in headers)
    assert b'turned off by the owner' not in body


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
    assert dev_server.APP_READS < dev_server.READ_LANE
    with budget.lane('app'):
        assert not budget.app_reads.acquire(False)  # a second app read must wait for the app slot
        with budget.lane('read'):  # so a fast owner read still has a lane immediately
            pass
    assert budget.app_reads.acquire(False)
    budget.app_reads.release()


def test_queued_app_reads_leave_fast_reads_a_backlog_token():
    budget = dev_server.Budget()
    with budget.lane('app'):  # one slow app read running
        for _ in range(dev_server.APP_BACKLOG - 1):
            assert budget.app_backlog.acquire(False)  # the rest of the app queue is full
        with pytest.raises(dev_server.Busy, match='app reads waiting'):
            with budget.lane('app'):
                pytest.fail('app backlog is full')
        assert budget.backlog._value == dev_server.READ_BACKLOG  # app reads take no fast-read tokens
        with budget.lane('read'):
            pass


def test_app_read_waits_one_deadline_not_two(monkeypatch):
    monkeypatch.setattr(dev_server, 'LANE_WAIT', 0.3)
    budget = dev_server.Budget()
    assert all(budget.app_reads.acquire(False) for _ in range(dev_server.APP_READS))  # slow app reads hold every app slot
    import time
    start = time.monotonic()
    with pytest.raises(dev_server.UpstreamError):
        with budget.lane('app'):
            pytest.fail('the app slot is held')
    assert time.monotonic() - start < 0.5
    for _ in range(dev_server.APP_READS):
        budget.app_reads.release()
    assert budget.app_backlog.acquire(False) and budget.backlog.acquire(False)


@pytest.mark.parametrize('code,passed', [('unavailable', True), ('failed', False), ('internal', False), ('app_unreachable', False)])
def test_only_unavailable_messages_pass_through_the_gate_client(monkeypatch, code, passed):
    import json
    from gate import client
    raw = json.dumps({'ok': False, 'error': {'code': code, 'message': 'see /opt/boxmunge/secret/path'}}).encode()
    class Response:
        status = 503
        def read(self, _):
            return raw
    class Connection:
        def __init__(self, _):
            pass
        def request(self, *_a, **_k):
            pass
        def getresponse(self):
            return Response()
        def close(self):
            pass
    monkeypatch.setattr(client, 'UnixConnection', Connection)
    with pytest.raises(OSError) as caught:
        client.Apid('/unused')('session.check', {})
    assert isinstance(caught.value, client.ApidRefused) is passed


def test_reused_screen_check_is_dropped_once_the_screen_expires(monkeypatch):
    import gate.app as gate_app
    from datetime import datetime, timedelta, timezone
    from gate.app import Gate
    soon = (datetime.now(timezone.utc) + timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
    calls = []
    def apid(operation, params):
        calls.append(1)
        return {'layout': 'office', 'project': None, 'plugin': 'dashboard', 'expires': soon}
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, b'g' * 32, 'a' * 64)
    gate.check('wall.check', 'ui.example.com', 's' * 43)
    gate.check('wall.check', 'ui.example.com', 's' * 43)
    assert len(calls) == 1
    monkeypatch.setattr(gate_app, '_not_expired', lambda value: False)
    gate.check('wall.check', 'ui.example.com', 's' * 43)
    assert len(calls) == 2


def test_three_screens_loading_one_layout_at_once_are_not_refused(tmp_path, monkeypatch):
    """Three screens poll the same ten-panel layout together: each distinct read is made once,
    the rest share it, and nobody is refused while the single wall lane works through the queue."""
    import time
    from concurrent.futures import ThreadPoolExecutor
    panels = 10
    layout = document()
    layout['panels'] = [{**layout['panels'][0], 'id': f'p{i}', 'at': {'x': 0, 'y': i, 'w': 4, 'h': 1}} for i in range(panels)]
    fixture = Reader(tmp_path)
    fixture.save(layout)
    calls = []
    def relay(*args, **kwargs):
        calls.append(1)
        time.sleep(0.05)
        return 200, {'ok': True, 'data': {'json': '{"count":3}'}}
    monkeypatch.setattr(dev_server, 'relay_api', relay)
    shared = make_handler('/api/wall/panel/p0').server
    shared.api_socket, shared.assets, shared.layout_overrides = 'unused', fixture.assets, fixture.overrides
    def one(panel):
        h = make_handler(f'/api/wall/panel/p{panel}')
        h.server = shared
        h.connection, _browser = socket.socketpair()
        return wall_api.serve(h.path, '', HEADERS, WallReader(h))[0]
    with ThreadPoolExecutor(max_workers=3 * panels) as pool:
        statuses = list(pool.map(one, [i for i in range(panels) for _ in range(3)]))
    assert statuses == [200] * (3 * panels)
    assert len(calls) == panels


def test_aborted_action_read_is_dropped_but_controls_are_not(monkeypatch):
    h = make_handler('/api/status', screen=False)
    server_side, browser = socket.socketpair()
    h.connection = server_side
    reached = []
    monkeypatch.setattr(dev_server, 'relay_api', lambda *a, **k: reached.append(a[2]) or (200, {'ok': True}))
    h.server.api_socket = 'unused'
    browser.close()
    with pytest.raises(dev_server.Busy, match='closed this request'):
        h._request_api('POST', '/v1/actions/status.get', {}, lane='read')
    with pytest.raises(dev_server.Busy, match='closed this request'):
        h._request_api('POST', '/v1/actions/project.get', {}, lane='app')
    assert reached == []
    # Controls and session mints are not reads: they still go through.
    assert h._request_api('POST', '/v1/actions/project.pause', {}, lane='control')[0] == 200
    assert h._request_api('POST', '/v1/session', {}, lane='read')[0] == 200
    assert len(reached) == 2


def test_closed_while_waiting_for_the_lane_drops_the_read(monkeypatch):
    h = make_handler('/api/status', screen=False)
    server_side, browser = socket.socketpair()
    h.connection = server_side
    reached = []
    monkeypatch.setattr(dev_server, 'relay_api', lambda *a, **k: reached.append(1) or (200, {'ok': True}))
    h.server.api_socket = 'unused'
    budget = h.server.budget
    for _ in range(dev_server.READ_LANE):
        budget.lanes['read'].acquire()
    threading.Timer(0.2, browser.close).start()
    threading.Timer(0.4, lambda: [budget.lanes['read'].release() for _ in range(dev_server.READ_LANE)]).start()
    with pytest.raises(dev_server.Busy, match='closed this request'):
        h._request_api('POST', '/v1/actions/status.get', {}, lane='read')
    assert reached == []


def test_accept_slots_keep_a_reserve_beyond_the_read_lanes_and_streams():
    reserve = dev_server.ACCEPT_SLOTS - (dev_server.WALL_BACKLOG + dev_server.WALL_FOLLOWERS)
    assert reserve >= dev_server.READ_BACKLOG + dev_server.APP_BACKLOG + dev_server.MAX_STREAMS + 6


def test_probe_and_app_read_never_hold_both_read_lanes(monkeypatch):
    budget = make_handler('/api/status', screen=False).server.budget
    with budget.lane('probe'):
        waiting = threading.Thread(target=lambda: _try_app(budget), daemon=True)
        waiting.start()
        with budget.lane('read'):  # a fast read still gets a lane while the app read waits
            assert not budget.app_reads.acquire(False)  # the probe holds the one slow slot
    waiting.join(20)


def _try_app(budget):
    with budget.lane('app'):
        pass
