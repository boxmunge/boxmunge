# SPDX-License-Identifier: Apache-2.0
"""Streams and Linux notification readiness support descriptor numbers above 1024."""
import fcntl
import os
import resource
import socket
import struct
import threading

import pytest

from boxmunge.api import root_state, sse
from boxmunge.api.apid import build_dev_app
from boxmunge.api.server import PeerStopping
from boxmunge.api.state_events import _KernelEvents
from tests.api.test_sse import open_stream
from tests.api.unix_http import serving


@pytest.fixture(autouse=True)
def descriptor_budget():
    before = resource.getrlimit(resource.RLIMIT_NOFILE)
    if before[0] <= 2048:
        if before[1] != resource.RLIM_INFINITY and before[1] <= 2048:
            pytest.skip("Host hard descriptor limit cannot exercise descriptors above 2048")
        resource.setrlimit(resource.RLIMIT_NOFILE, (2049, before[1]))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, before)


def high_descriptor(fd):
    return fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 2048)


def test_peer_stopping_supports_a_high_socket_descriptor():
    left, right = socket.socketpair()
    with left, right, socket.socket(fileno=high_descriptor(left.fileno())) as peer:
        stopping = PeerStopping(threading.Event(), peer)
        assert peer.fileno() > 1024
        assert not stopping.is_set()
        assert not stopping.wait(.01)
        right.shutdown(socket.SHUT_WR)
        assert stopping.wait(.1)


def test_stream_remains_open_on_a_high_accepted_descriptor(fixture_paths, sock_path, monkeypatch):
    monkeypatch.setattr(sse, "HEARTBEAT_INTERVAL", .01)
    monkeypatch.setattr(sse, "MAX_DURATION", .05)
    with serving(build_dev_app(fixture_paths.root, "dashboard"), sock_path) as server:
        accept = server.get_request
        descriptors = []
        def high_accept():
            peer, address = accept()
            try:
                high = socket.socket(fileno=high_descriptor(peer.fileno()))
            finally:
                peer.close()
            descriptors.append(high.fileno())
            return high, address
        monkeypatch.setattr(server, "get_request", high_accept)
        connection, response = open_stream(sock_path, "/v1/events")
        try:
            body = response.read()
            assert descriptors and descriptors[0] > 1024
            assert b": heartbeat" in body
            assert b"event: reconnect" in body
        finally:
            response.close()
            connection.close()


def test_linux_notification_readiness_supports_a_high_descriptor(paths):
    read, write = os.pipe()
    watch = _KernelEvents.__new__(_KernelEvents)
    watch.queue = None
    watch.fd = high_descriptor(read)
    watch.directory = os.open(root_state.directory(paths), os.O_RDONLY)
    watch.name = b"ui-ceremonies.json"
    os.close(read)
    try:
        assert watch.fd > 1024
        assert not watch.changed(0)
        name = watch.name + b"\0"
        os.write(write, struct.pack("iIII", 1, 0x8, 0, len(name)) + name)
        assert watch.changed(.1)
        assert not watch.changed(0)
    finally:
        watch.close()
        os.close(write)
