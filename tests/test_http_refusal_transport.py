# SPDX-License-Identifier: Apache-2.0
"""Busy HTTP transports consume requests before closing their connection."""
import importlib
import threading
from types import SimpleNamespace

import pytest

from boxmunge.api import server
from plugins import dev_server


class Request:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.events = []
        self.wire = b''

    def settimeout(self, timeout):
        self.events.append(('timeout', timeout))

    def setblocking(self, value):
        self.events.append(('blocking', value))

    def recv(self, limit):
        self.events.append(('recv', limit))
        if not self.chunks:
            raise TimeoutError
        data = self.chunks.pop(0)
        if len(data) > limit:
            self.chunks.insert(0, data[limit:])
        return data[:limit]

    def sendall(self, wire):
        assert not any(self.chunks), 'connection closed with unread request bytes'
        self.events.append(('send', len(wire)))
        self.wire += wire

    send = sendall


def refuse(transport, request):
    if transport == 'apid':
        host = server.UnixHTTPServer.__new__(server.UnixHTTPServer)
        host.app, host._max_connections = SimpleNamespace(), 0
        host._slots = threading.BoundedSemaphore(0)
    else:
        host = dev_server.DevServer.__new__(dev_server.DevServer)
        host.slots = SimpleNamespace(acquire=lambda **kwargs: False)
    host.shutdown_request = lambda connection: connection.events.append(('close', None))
    host.process_request(request, None)


@pytest.mark.parametrize('transport', ['apid', 'plugin'])
@pytest.mark.parametrize('chunks', [
    [b'GET / HTTP/1.1\r\nHost: box\r\n\r\n'],
    [b'POST / HTTP/1.1\r\nHost: box\r\nContent-Length: 7\r\n\r\n', b'{"', b'a":1}'],
])
def test_busy_response_consumes_the_request(transport, chunks):
    request = Request(chunks)
    refuse(transport, request)
    assert request.wire.startswith(b'HTTP/1.1 503 ')
    assert request.events[-1][0] == 'close'
    assert next(i for i, e in enumerate(request.events) if e[0] == 'recv') < next(
        i for i, e in enumerate(request.events) if e[0] == 'send')


@pytest.mark.parametrize('transport', ['apid', 'plugin'])
def test_an_idle_busy_peer_still_receives_a_response(transport):
    request = Request([])
    refuse(transport, request)
    assert request.wire.startswith(b'HTTP/1.1 503 ')
    assert request.events[-1][0] == 'close'
    assert any(event[0] == 'timeout' and 0 < event[1] <= .1 for event in request.events)


@pytest.mark.parametrize('module', ['boxmunge.api.http_refusal', 'plugins.http_refusal'])
def test_refusal_drain_has_byte_and_time_bounds(module, monkeypatch):
    helper = importlib.import_module(module)
    chunks = [b'x' * 4096] * 100
    request = Request(chunks)
    helper.drain_request(request)
    assert request.chunks  # an unframed stream cannot keep the accept loop busy forever
    assert sum(event[1] for event in request.events if event[0] == 'recv') <= 128 * 1024
    clock = iter([0, .01, .2])
    monkeypatch.setattr(helper.time, 'monotonic', lambda: next(clock))
    request = Request(chunks)
    helper.drain_request(request)
    assert len([event for event in request.events if event[0] == 'recv']) == 1


@pytest.mark.parametrize('module', ['boxmunge.api.http_refusal', 'plugins.http_refusal'])
def test_a_complete_request_is_not_waited_on_again(module):
    drain = importlib.import_module(module).drain_request
    get = Request([b'GET /x HTTP/1.1\r\nHost: a\r\n\r\n'])
    drain(get)
    assert [e for e in get.events if e[0] == 'recv'] == [('recv', 4096)]    # no second read
    post = Request([b'POST /x HTTP/1.1\r\nContent-Length: 6\r\n\r\nab', b'cdef'])
    drain(post)
    assert not any(post.chunks)                       # the announced body was read
    assert [e for e in post.events if e[0] == 'recv'] == [('recv', 4096)] * 2


@pytest.mark.parametrize('module', ['boxmunge.api.http_refusal', 'plugins.http_refusal'])
def test_an_absurd_content_length_does_not_raise(module):
    drain = importlib.import_module(module).drain_request
    request = Request([b'POST /x HTTP/1.1\r\nContent-Length: ' + b'9' * 5000 + b'\r\n\r\n'])
    drain(request)                                   # no ValueError escapes the accept loop
    assert request.chunks == []
