# SPDX-License-Identifier: Apache-2.0
"""Kernel-peer budgets preserve worker and operator access under plugin load."""
import http.client
import json
import socket
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

from boxmunge.api import app_worker
from tests.api.unix_http import serving


def test_plugin_limit_preserves_other_plugins_and_reserved_host_requests(sock_path, monkeypatch):
    monkeypatch.setattr(socket, 'SO_PEERCRED', 17, raising=False)
    # Named unix peers stand in for SO_PEERCRED identities on non-Linux test hosts.
    monkeypatch.setattr(app_worker, '_peer_credentials', lambda connection:
        (123, int(Path(connection.getpeername()).name.split('-')[0]), 0))
    calls = []
    class Requests:
        def __init__(self, service):
            pass
        def call(self, operation, doc, peer):
            calls.append((operation, doc, peer[1]))
            return {}
    monkeypatch.setattr('boxmunge.api.root_requests.RootRequests', Requests)
    service = SimpleNamespace(worker_uid=1000, run=lambda identifier, peer: {'id': identifier})
    app = app_worker.AppWorkerApiApp(None, service)
    serial = 0
    with ExitStack() as cleanup:
        host = cleanup.enter_context(serving(app, sock_path))
        def connect(uid):
            nonlocal serial
            serial += 1
            peer = sock_path.with_name(f'{uid}-{serial}')
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cleanup.callback(sock.close)
            cleanup.callback(peer.unlink, missing_ok=True)
            sock.settimeout(2)
            sock.bind(str(peer))
            sock.connect(str(sock_path))
            return sock
        def request(uid, path, body):
            sock = connect(uid)
            payload = json.dumps(body).encode()
            wire = (f'POST {path} HTTP/1.1\r\nHost: apid\r\nContent-Length: {len(payload)}\r\n'
                    'Connection: close\r\n\r\n').encode() + payload
            try:
                sock.sendall(wire)
            except BrokenPipeError:
                pass  # Admission refusal can arrive before the client sends.
            response = http.client.HTTPResponse(sock)
            response.begin()
            return response.status, json.loads(response.read())
        def hold(uid):
            # A peer that has not sent its request already owns its early lease.
            return connect(uid)
        def wait_count(count):
            with host._live_changed:
                assert host._live_changed.wait_for(lambda: len(host._live) == count, 2)
        first = [hold(62000) for _ in range(app_worker.PEER_CONNECTIONS)]
        wait_count(4)
        assert request(62000, '/v1/local/plugin', {})[0] == 503
        assert request(62001, '/v1/local/plugin', {})[0] == 200
        # Fill all plugin slots using distinct peers: none can touch host slots.
        held = first + [hold(uid) for uid in range(62001, 62004)
                        for _ in range(app_worker.PEER_CONNECTIONS)]
        wait_count(app_worker.PLUGIN_CONNECTIONS)
        assert request(62004, '/v1/local/plugin', {})[0] == 503
        for uid in (0, service.worker_uid):
            assert request(uid, '/v1/local/verify', {'id': 'job'})[0] == 200
            assert request(uid, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
            assert request(uid, '/v1/local/operator', {'operation': 'digest', 'value': ''})[0] == 200
        assert request(service.worker_uid, '/v1/worker/app', {'id': 'app-job'})[0] == 200
        assert any(operation == 'operator' and doc['operation'] == 'sessions.revoke'
                   for operation, doc, _ in calls)
        for sock in held:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        wait_count(0)
        assert app._short_peers == {} and app._plugin_connections == app._host_connections == 0
        assert request(62000, '/v1/local/plugin', {})[0] == 200


def test_worker_tasksmax_reserves_short_requests_at_full_stream_capacity():
    unit = Path('systemd/boxmunge-apid-worker.service').read_text()
    tasks = int(next(line.split('=', 1)[1] for line in unit.splitlines() if line.startswith('TasksMax=')))
    # Each accepted short connection has a handler and an HTTP watchdog timer.
    required = app_worker.AppWorkerApiApp.max_streams + 2 * (
        app_worker.PLUGIN_CONNECTIONS + app_worker.HOST_CONNECTIONS) + app_worker.TASK_HEADROOM
    assert tasks >= required
