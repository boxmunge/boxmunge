# SPDX-License-Identifier: Apache-2.0
"""A received HTTP refusal differs from a failure before delivery."""
import socket
import threading

import pytest

from boxmunge.app_transport import TransportError, UnixTransport


@pytest.mark.parametrize("status,redirect", [(b"403 Forbidden", False), (b"500 Server Error", False),
                                             (b"302 Found", True), (b"307 Temporary Redirect", True)])
def test_read_http_refusal_records_delivery(status, redirect):
    client, server = socket.socketpair()
    def respond():
        try:
            server.recv(16384)
            server.sendall(b"HTTP/1.0 " + status + b"\r\nContent-Length: 0\r\n\r\n")
        finally:
            server.close()
    thread = threading.Thread(target=respond)
    thread.start()
    try:
        with pytest.raises(TransportError) as exc:
            UnixTransport(connector=lambda *a, **k: client).request("unused", 1, 1, "GET", "/stats", b"", {}, 1000, 1024)
        assert exc.value.request_started and not exc.value.may_have_run
        assert exc.value.code == "app_rejected"
        assert str(exc.value).startswith("App returned HTTP " + status.split()[0].decode())
        # Only a redirect is described as one.
        assert ("redirects are refused" in str(exc.value)) == redirect
    finally:
        client.close()
        thread.join(2)


def test_failed_connect_is_known_to_precede_delivery():
    def refused(*args, **kwargs):
        raise ConnectionRefusedError("No listener")
    with pytest.raises(TransportError) as exc:
        UnixTransport(connector=refused).request("unused", 1, 1, "POST", "/reset", b"{}", {}, 1000, 1024)
    assert not exc.value.request_started and not exc.value.may_have_run
