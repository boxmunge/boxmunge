# SPDX-License-Identifier: Apache-2.0
"""Kernel-peer budgets preserve worker and operator access under plugin load."""
import http.client
import json
import os
import socket
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.api import app_worker
from boxmunge.api.plugin_grants import PluginGrants
from tests.api.unix_http import serving


@contextmanager
def worker_server(sock_path, paths, monkeypatch, plugin_count):
    monkeypatch.setattr(socket, 'SO_PEERCRED', 17, raising=False)
    # Named Unix peers stand in for kernel identities on non-Linux test hosts.
    monkeypatch.setattr(app_worker, '_peer_credentials', lambda connection:
        (123, int(Path(connection.getpeername()).name.split('-')[0]), 0))
    entries = {f'plugin-{number}': {'revision': 'r1', 'grant': 'observe', 'projects': 'all',
               'host': f'plugin-{number}.example.com', 'uid': 62000 + number}
               for number in range(plugin_count)}
    (paths.config / 'plugins.yml').write_text(json.dumps({'version': 1, 'plugins': entries}))
    (paths.config / 'plugins.yml').chmod(0o600)
    calls = []
    class Requests:
        def __init__(self, service):
            pass
        def call(self, operation, doc, peer):
            calls.append((operation, doc, peer[1]))
            return {}
    monkeypatch.setattr('boxmunge.api.root_requests.RootRequests', Requests)
    service = SimpleNamespace(worker_uid=1000, run=lambda identifier, peer: {'id': identifier})
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid())))
    app = app_worker.AppWorkerApiApp(invoker, service)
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
        def wait_count(count):
            with host._live_changed:
                assert host._live_changed.wait_for(lambda: len(host._live) == count, 2)
        yield SimpleNamespace(app=app, service=service, calls=calls, connect=connect,
                              request=request, wait_count=wait_count)


@pytest.mark.parametrize('plugins', [5, 12])
def test_every_installed_plugin_can_hold_four_requests_without_spending_host_slots(sock_path, paths, monkeypatch, plugins):
    with worker_server(sock_path, paths, monkeypatch, plugins) as worker:
        # One full allowance leaves every other plugin's own allowance usable.
        held = [worker.connect(62000) for _ in range(app_worker.PEER_CONNECTIONS)]
        worker.wait_count(4)
        assert worker.request(62000, '/v1/local/plugin', {})[0] == 503
        assert worker.request(62001, '/v1/local/plugin', {})[0] == 200
        worker.wait_count(len(held))
        for uid in range(62001, 62000 + plugins):
            for _ in range(app_worker.PEER_CONNECTIONS):
                held.append(worker.connect(uid))
                # Test accepted concurrent work, rather than the kernel's
                # small pending-connect backlog while the registry is read.
                worker.wait_count(len(held))
        worker.wait_count(plugins * app_worker.PEER_CONNECTIONS)
        for uid in range(62000, 62000 + plugins):
            assert worker.request(uid, '/v1/local/plugin', {})[0] == 503
        for uid in (0, worker.service.worker_uid):
            assert worker.request(uid, '/v1/local/verify', {'id': 'job'})[0] == 200
            assert worker.request(uid, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
            assert worker.request(uid, '/v1/local/operator', {'operation': 'digest', 'value': ''})[0] == 200
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'app-job'})[0] == 200
        for sock in held:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        worker.wait_count(0)
        assert worker.app._short_peers == {}
        assert worker.app._plugin_connections == worker.app._host_connections == 0
        assert worker.request(62000, '/v1/local/plugin', {})[0] == 200


def test_root_can_revoke_sessions_while_deploy_uses_all_its_host_slots(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        deploy = [worker.connect(worker.service.worker_uid)
                  for _ in range(app_worker.HOST_CONNECTIONS - app_worker.ROOT_CONNECTIONS)]
        worker.wait_count(6)
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'seventh'})[0] == 503
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'eighth'})[0] == 503
        roots = [worker.connect(0) for _ in range(app_worker.ROOT_CONNECTIONS - 1)]
        worker.wait_count(7)
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
        assert any(operation == 'operator' and doc['operation'] == 'sessions.revoke'
                   for operation, doc, _ in worker.calls)
        for sock in [*deploy, *roots]:
            sock.shutdown(socket.SHUT_RDWR)
            sock.close()
        worker.wait_count(0)
        assert worker.app._host_connections == worker.app._deploy_connections == 0
        assert worker.request(worker.service.worker_uid, '/v1/worker/app', {'id': 'next'})[0] == 200


def test_plugin_pool_tracks_registration_changes_and_host_requests_ignore_unreadable_grants(sock_path, paths, monkeypatch):
    with worker_server(sock_path, paths, monkeypatch, 1) as worker:
        assert worker.app._plugin_connection_limit() == 4
        record = json.loads((paths.config / 'plugins.yml').read_text())
        first = record['plugins']['plugin-0']
        record['plugins']['plugin-1'] = {**first, 'uid': 62001, 'host': 'second.example.com'}
        (paths.config / 'plugins.yml').write_text(json.dumps(record))
        assert worker.app._plugin_connection_limit() == 8
        (paths.config / 'plugins.yml').write_text('plugins: [')
        assert worker.request(62000, '/v1/local/plugin', {})[0] == 503
        assert worker.request(0, '/v1/local/operator', {'operation': 'sessions.revoke', 'value': 'session'})[0] == 200
        assert worker.request(worker.service.worker_uid, '/v1/local/verify', {'id': 'job'})[0] == 200


def test_worker_tasksmax_reserves_full_plugin_and_stream_capacity():
    unit = Path('systemd/boxmunge-apid-worker.service').read_text()
    tasks = int(next(line.split('=', 1)[1] for line in unit.splitlines() if line.startswith('TasksMax=')))
    required = app_worker.AppWorkerApiApp.max_streams + 2 * (
        app_worker.MAX_PLUGIN_CONNECTIONS + app_worker.HOST_CONNECTIONS) + app_worker.TASK_HEADROOM
    twelve_plugins = app_worker.AppWorkerApiApp.max_streams + 2 * (
        12 * app_worker.PEER_CONNECTIONS + app_worker.HOST_CONNECTIONS) + app_worker.TASK_HEADROOM
    assert twelve_plugins == 656
    assert required == 1584
    assert tasks >= required
