# SPDX-License-Identifier: Apache-2.0
"""Signed stream admission, real chunked input and prompt idle cancellation."""
import asyncio
import socket
import threading
import time

import pytest

from boxmunge.app_event_parser import EventParser
from boxmunge.app_event_transport import EventConnection
from boxmunge.app_transport import TransportError


def setup_peer(monkeypatch, reply):
    left, right = socket.socketpair()
    monkeypatch.setattr("boxmunge.app_event_transport.connect", lambda *a, **kw: left)
    request = []
    done = threading.Event()
    def server():
        try:
            raw = b""
            while not raw.endswith(b"\r\n\r\n"):
                part = right.recv(4096)
                if not part:
                    return
                raw += part
            request.append(raw)
            right.sendall(reply)
            done.wait(3)
        except OSError:
            pass
        finally:
            right.close()
    worker = threading.Thread(target=server)
    worker.start()
    return worker, done, request


def test_real_chunked_stream_and_idle_close_interrupt_a_reader(monkeypatch):
    body = b'event: changed\ndata: {"count":1}\n\n'
    reply = (b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n" +
             f"{len(body):x}\r\n".encode() + body + b"\r\n")
    server, done, request = setup_peer(monkeypatch, reply)
    async def scenario():
        connection = await EventConnection.connect("ignored", 1, 1, "/admin/events", {"Boxmunge-Principal": "project:shop"})
        result, read = [], asyncio.Event()
        async def consume():
            parser = EventParser(4096)
            async for chunk in connection.chunks():
                result.extend(parser.feed(chunk))
                read.set()
        worker = asyncio.create_task(consume())
        try:
            await asyncio.wait_for(read.wait(), 1)
            assert result == [("changed", {"count": 1}, None)]
            assert b"GET /admin/events HTTP/1.1" in request[0]
            assert b"Accept: text/event-stream" in request[0]
            started = time.monotonic()
            connection.close()
            await asyncio.wait_for(worker, 1)
            assert time.monotonic() - started < 1
        finally:
            connection.close()
            await asyncio.wait_for(worker, 1)
    try:
        asyncio.run(scenario())
    finally:
        done.set()
        server.join(2)


@pytest.mark.parametrize("reply", [b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Type: text/event-stream\r\n\r\n"])
def test_invalid_stream_responses_never_reach_subscribers(monkeypatch, reply):
    server, done, _ = setup_peer(monkeypatch, reply)
    try:
        with pytest.raises(TransportError):
            asyncio.run(EventConnection.connect("ignored", 1, 1, "/admin/events", {}))
    finally:
        done.set()
        server.join(2)
    assert not server.is_alive()
