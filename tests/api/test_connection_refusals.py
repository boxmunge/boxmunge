# SPDX-License-Identifier: Apache-2.0
"""Admission messages identify the exhausted budget and the next step."""
import json
import os
import socket
import threading
from types import SimpleNamespace

import pytest

from boxmunge.api import app_worker, server
from boxmunge.api.plugin_grants import PluginGrants
from tests.userns_helpers import S, ready_box


class Connection:
    def __init__(self, uid):
        self.uid, self.wire = uid, b''

    def settimeout(self, timeout):
        pass

    def recv(self, limit):
        return b''

    def sendall(self, wire):
        self.wire += wire

    def shutdown(self, how):
        pass

    def close(self):
        pass


@pytest.fixture
def worker(paths, monkeypatch):
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(socket, 'SO_PEERCRED', 17, raising=False)
    monkeypatch.setattr(app_worker, '_peer_credentials', lambda connection: (123, connection.uid, 0))
    entries = {f'plugin-{number}': {'revision': 'r1', 'grant': {}, 'all': 'observe',
               'host': f'plugin-{number}.example.com', 'uid': 62000 + number}
               for number in range(2)}
    (paths.config / 'plugins.yml').write_text(json.dumps({'version': 1, 'plugins': entries}))
    (paths.config / 'plugins.yml').chmod(0o600)
    service = SimpleNamespace(worker_uid=1000)
    invoker = SimpleNamespace(paths=paths, _authorization=SimpleNamespace(grants=PluginGrants(paths, owner=os.getuid())))
    app = app_worker.AppWorkerApiApp(invoker, service)
    releases = []

    def hold(uid, count):
        for _ in range(count):
            release = app.acquire_connection(Connection(uid))
            assert callable(release)
            releases.append(release)

    yield SimpleNamespace(app=app, hold=hold)
    for release in releases:
        release()


def assert_refusal(app, limit, uid=0, *, cap=16):
    host = server.UnixHTTPServer.__new__(server.UnixHTTPServer)
    host.app, host._max_connections = app, cap
    host._slots = threading.BoundedSemaphore(cap)
    connection = Connection(uid)
    host.process_request(connection, None)
    head, _, payload = connection.wire.partition(b'\r\n\r\n')
    assert head.startswith(b'HTTP/1.1 503 ')
    body = json.loads(payload)
    assert body['error']['code'] == 'unavailable'
    message = body['error']['message'].lower()
    assert limit in message
    assert 'retry' in message and ('finish' in message or 'close' in message)


def test_server_connection_cap_names_the_limit():
    assert_refusal(SimpleNamespace(), 'server-wide connection cap (0 connections)', cap=0)


def test_worker_host_cap_names_the_limit(worker):
    worker.hold(1000, 6)
    worker.hold(0, 2)
    assert_refusal(worker.app, 'server-wide host connection cap (8)')


def test_worker_deploy_budget_names_the_caller_limit(worker):
    worker.hold(1000, 6)
    assert_refusal(worker.app, "caller's per-peer connection budget (6)", 1000)


def test_worker_plugin_budget_names_the_caller_limit(worker):
    worker.hold(S + 62000, 4)
    assert_refusal(worker.app, "caller's per-peer connection budget (4)", S + 62000)


def test_worker_plugin_pool_limit_names_the_plugin_limit(worker):
    worker.hold(S + 62000, 4)
    grants = worker.app._invoker._authorization.grants
    record = json.loads(grants.path.read_text())
    del record['plugins']['plugin-0']
    grants.path.write_text(json.dumps(record))
    assert_refusal(worker.app, 'plugin connection limit (4)', S + 62001)
