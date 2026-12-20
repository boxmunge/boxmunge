# SPDX-License-Identifier: Apache-2.0
"""The forward-auth listener stays available while body capacity is busy."""
import http.client
import json
import socket
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from types import SimpleNamespace

import pytest

from gate.app import Server, UpstreamBusy
from tests.gate_headers import MessageGate
from gate.client import AppearanceUnreadable
from tests.test_gate import KEY, TOKEN, Gate, headers


def test_body_deadline_and_independent_forward_auth_listener():
    gate = MessageGate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                lambda *args: {"plugin": "dashboard"}, KEY, TOKEN)
    with ExitStack() as cleanup:
        main = cleanup.enter_context(Server(("127.0.0.1", 0), gate))
        forward = cleanup.enter_context(Server(("127.0.0.1", 0), gate, forward_only=True))
        for server in (main, forward):
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            cleanup.callback(worker.join, 3)
            cleanup.callback(server.shutdown)
        pending = []
        for _ in range(4):
            sock = cleanup.enter_context(socket.create_connection(main.server_address, timeout=3))
            sock.sendall(b"POST /api/login.start HTTP/1.1\r\nHost: auth.example.com\r\nContent-Length: 100\r\n\r\n")
            pending.append(sock)
        until = time.monotonic() + 1
        while main.body_slots._value != 0 and time.monotonic() < until:
            threading.Event().wait(.01)
        assert main.body_slots._value == 0
        client = http.client.HTTPConnection(*main.server_address, timeout=1)
        cleanup.callback(client.close)
        client.request("POST", "/api/login.start", b"{}", {"Host": "auth.example.com"})
        assert client.getresponse().status == 503
        client = http.client.HTTPConnection(*forward.server_address, timeout=1)
        cleanup.callback(client.close)
        client.request("GET", "/forward-auth", headers={**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=" + "s" * 43})
        assert client.getresponse().status == 200
        for sock in pending:
            assert b"400" in sock.recv(1024)


@pytest.mark.parametrize("held", ["login.start", "session.check"])
def test_apid_capacity_is_reserved_between_forward_auth_and_ceremonies(held, monkeypatch):
    monkeypatch.setattr("gate.app.APID_SLOT_WAIT", .1)
    count = 8 if held == 'login.start' else 4
    entered, release = threading.Barrier(count+1), threading.Event()
    def apid(operation, params):
        if operation == held:
            entered.wait(timeout=5)
            assert release.wait(5)
        return {"plugin": "dashboard", "id": "challenge"}
    gate = MessageGate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                apid, KEY, TOKEN)
    with ThreadPoolExecutor(max_workers=8) as pool:
        requests = [pool.submit(gate._apid, held, {}) for _ in range(count)]
        try:
            entered.wait(timeout=5)
            with pytest.raises(UpstreamBusy, match="capacity"):
                gate._apid(held, {})
            if held == "login.start":
                request = {**headers("ui.example.com"), "Cookie": "__Host-boxmunge-session=" + "s" * 43}
                assert gate.handle("GET", "/forward-auth", request, b"")[0] == 200
            else:
                assert gate.handle("POST", "/api/login.start", headers(csrf=True),
                                   b'{"host":"ui.example.com","nonce_hash":"binding"}')[0] == 200
        finally:
            release.set()
        for request in requests:
            request.result(timeout=5)
    # Every exit path returns its allocation.
    assert gate.auth_slots._value == 4 and gate.ceremony_slots._value == 8


def test_anonymous_page_burst_shares_one_refresh_and_leaves_ceremonies_available():
    ready, entered, release = threading.Barrier(17), threading.Event(), threading.Event()
    calls, guard = [], threading.Lock()
    def apid(operation, params):
        if operation == 'appearance.get':
            with guard:
                calls.append(operation)
            entered.set()
            assert release.wait(10)
            return {'theme': 'fathom', 'mode': 'auto'}
        return {'id': 'challenge'}
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, KEY, TOKEN)
    def load(index):
        ready.wait(timeout=10)
        return gate.handle('GET', '/login' if index % 2 else '/api/context', headers(), b'')
    with ThreadPoolExecutor(max_workers=16) as pool:
        requests = [pool.submit(load, index) for index in range(16)]
        try:
            ready.wait(timeout=10)
            assert entered.wait(10)
            assert gate.handle('POST', '/api/login.start', headers(csrf=True),
                               b'{"host":"ui.example.com","nonce_hash":"binding"}')[0] == 200
            assert gate.handle('POST', '/api/approval.complete', headers(csrf=True), b'{}')[0] == 200
        finally:
            release.set()
        assert all(request.result(timeout=10)[0] == 200 for request in requests)
    assert calls == ['appearance.get']
    assert gate.auth_slots._value == 4 and gate.ceremony_slots._value == 8


def test_cached_appearance_has_a_short_ttl_and_leaves_the_last_ceremony_slot_free(monkeypatch):
    clock, calls = [100.0], []
    monkeypatch.setattr('gate.app.time', SimpleNamespace(**{**vars(time), 'monotonic': lambda: clock[0]}))
    def apid(operation, params):
        calls.append(operation)
        return {'theme': 'fathom', 'mode': 'light'} if operation == 'appearance.get' else {'id': 'challenge'}
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, KEY, TOKEN)
    assert json.loads(gate.handle('GET', '/api/context', headers(), b'')[2])['appearance']['theme'] == 'fathom'
    with ExitStack() as held:
        for _ in range(7):
            assert gate.ceremony_slots.acquire(blocking=False)
            held.callback(gate.ceremony_slots.release)
        clock[0] += 4
        for _ in range(16):
            assert gate.handle('GET', '/login', headers(), b'')[0] == 200
        assert gate.handle('POST', '/api/login.start', headers(csrf=True), b'{}')[0] == 200
        assert calls == ['appearance.get', 'login.start']
    clock[0] += 1
    assert gate.appearance() == {'theme': 'fathom', 'mode': 'light'}
    assert calls == ['appearance.get', 'login.start', 'appearance.get']


@pytest.mark.parametrize('failure', [OSError('transport failed'), AppearanceUnreadable('state unreadable'),
                                    {'theme': 'broken contract'}])
def test_failed_appearance_refresh_is_not_cached_and_the_next_load_retries(monkeypatch, failure):
    clock, calls = [100.0], []
    monkeypatch.setattr('gate.app.time', SimpleNamespace(**{**vars(time), 'monotonic': lambda: clock[0]}))
    results = iter([{'theme': 'fathom', 'mode': 'light'}, failure, {'theme': 'sodium', 'mode': 'dark'}])
    def apid(operation, params):
        calls.append(operation)
        value = next(results)
        if isinstance(value, Exception):
            raise value
        return value
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    assert gate.appearance() == {'theme': 'fathom', 'mode': 'light'}
    clock[0] += 5
    if isinstance(failure, AppearanceUnreadable):
        assert gate.appearance() == {'theme': 'graphite', 'mode': 'dark'}
    else:
        with pytest.raises(OSError if isinstance(failure, OSError) else RuntimeError):
            gate.appearance()
    assert gate.appearance() == {'theme': 'sodium', 'mode': 'dark'}
    assert calls == ['appearance.get'] * 3


def test_stalled_appearance_leader_does_not_hold_waiters_past_their_timeout(monkeypatch):
    monkeypatch.setattr('gate.app.APPEARANCE_WAIT_TIMEOUT', .05, raising=False)
    entered, release, calls = threading.Event(), threading.Event(), []
    def apid(operation, params):
        calls.append(operation)
        entered.set()
        assert release.wait(10)
        return {'theme': 'fathom', 'mode': 'light'}
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    with ThreadPoolExecutor(max_workers=3) as pool:
        leader = pool.submit(gate.appearance)
        try:
            assert entered.wait(3)
            waiters = [pool.submit(gate.handle, 'GET', route, headers(), b'')
                       for route in ('/login', '/api/context')]
            for route, waiter in zip(('/login', '/api/context'), waiters):
                status, _, body = waiter.result(timeout=2)
                assert status == 200
                if route == '/login':
                    assert b'data-theme="graphite" data-mode="dark"' in body
                else:
                    assert json.loads(body)['appearance'] == {'theme': 'graphite', 'mode': 'dark'}
            assert not leader.done() and calls == ['appearance.get']
        finally:
            release.set()
        assert leader.result(timeout=3) == {'theme': 'fathom', 'mode': 'light'}
    # A timed-out waiter neither clears the leader nor caches its default.
    assert gate.appearance() == {'theme': 'fathom', 'mode': 'light'}
    assert calls == ['appearance.get']


def test_completed_refresh_socket_timeout_is_not_a_wait_timeout():
    pending = Future()
    pending.set_exception(TimeoutError('apid socket timeout'))
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {}},
                lambda *a: pytest.fail('should share the existing result'), KEY, TOKEN)
    gate._appearance_pending = pending
    with pytest.raises(TimeoutError, match='apid socket timeout'):
        gate.appearance()


def test_an_immediate_retry_during_failure_publication_starts_a_new_refresh(monkeypatch):
    published, calls, futures = [], [], []
    def apid(*args):
        calls.append('appearance.get')
        if len(calls) == 1:
            raise AppearanceUnreadable('state unreadable')
        return {'theme': 'fathom', 'mode': 'light'}
    gate = MessageGate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    def new_future():
        pending = Future()
        if not futures:
            pending.add_done_callback(lambda _: published.append(gate.appearance()))
        futures.append(pending)
        return pending
    monkeypatch.setattr('gate.app.Future', new_future)
    assert gate.appearance() == {'theme': 'graphite', 'mode': 'dark'}
    assert published == [{'theme': 'fathom', 'mode': 'light'}]
    assert gate.appearance() == {'theme': 'fathom', 'mode': 'light'}
    assert calls == ['appearance.get'] * 2


@pytest.mark.parametrize("operation", ["login.start", "session.check", "wall.check"])
@pytest.mark.parametrize("error", [OSError, ValueError])
def test_apid_failures_return_upstream_capacity(operation, error):
    def apid(*args):
        raise error("injected failure")
    gate = MessageGate({"auth_host": "auth.example.com", "hosts": {}}, apid, KEY, TOKEN)
    for _ in range(12):
        with pytest.raises(error, match="injected failure"):
            gate._apid(operation, {})
    assert gate.auth_slots._value == 4 and gate.ceremony_slots._value == 8
    assert gate.wall_slots._value == 4
