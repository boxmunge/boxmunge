# SPDX-License-Identifier: Apache-2.0
"""Real HTTP callers receive busy responses after sending their requests."""
import http.client
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.api import server
from plugins import dev_server
from plugins.server import PluginServer
from tests.api.unix_http import call, serving


@pytest.mark.parametrize('method,body', [('GET', None), ('POST', b'x' * 65536)])
def test_apid_busy_response_reaches_a_real_caller(sock_path, monkeypatch, method, body):
    monkeypatch.setattr(server, 'MAX_CONNECTIONS', 0)
    with serving(SimpleNamespace(), sock_path):
        status, payload = call(sock_path, method, '/v1/actions', body)
    assert status == 503
    assert payload['error']['code'] == 'unavailable'


@pytest.mark.parametrize('method,body', [('GET', None), ('POST', b'x' * 65536)])
def test_plugin_busy_response_reaches_a_real_caller(tmp_path, monkeypatch, method, body):
    monkeypatch.setattr(dev_server, 'ACCEPT_WAIT', 0)
    assets = Path(__file__).resolve().parents[2] / 'plugins' / 'dashboard-starter'
    host = PluginServer(assets, tmp_path / 'unused', 'dashboard.example', ('127.0.0.1', 0))
    host.slots = threading.BoundedSemaphore(0)
    thread = threading.Thread(target=host.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection('127.0.0.1', host.server_address[1], timeout=5)
    try:
        connection.request(method, '/api/actions', body=body)
        response = connection.getresponse()
        assert response.status == 503
        assert response.read() == b''
    finally:
        connection.close()
        host.shutdown()
        host.server_close()
        thread.join(timeout=2)
