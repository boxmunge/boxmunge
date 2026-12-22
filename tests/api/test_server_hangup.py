# SPDX-License-Identifier: Apache-2.0
"""A client that hangs up before apid writes its response is one quiet line, not a
traceback (gate 0.13.7 A7: a curl -m 5 giving up on a cold-started service)."""
from __future__ import annotations

import json
import socket
import threading
import time

from tests.api.test_server import _test_app
from tests.api.unix_http import serving


def test_a_client_hang_up_logs_one_line_and_no_traceback(paths, sock_path, capsys) -> None:
    hung_up, answered = threading.Event(), threading.Event()

    def slow(params, ctx):
        hung_up.wait(timeout=5)
        answered.set()
        return {"ok": True}

    with serving(_test_app(paths, ("test.slow", slow)), sock_path):
        body = json.dumps({"params": {}}).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(str(sock_path))
            client.sendall(b"POST /v1/actions/test.slow HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                           b"Content-Length: %d\r\n\r\n%s" % (len(body), body))
        hung_up.set()   # gone before the response is written
        assert answered.wait(timeout=5)
        err = ""
        deadline = time.monotonic() + 5
        while "hung up" not in err and time.monotonic() < deadline:
            time.sleep(0.05)
            err += capsys.readouterr().err
        assert err.count("apid: the client hung up before its response was sent\n") == 1, err
        assert "Traceback" not in err and "BrokenPipeError" not in err
    assert "Traceback" not in capsys.readouterr().err


def test_a_connection_reset_is_quiet_too_and_any_other_error_keeps_its_traceback(paths, sock_path, capsys) -> None:
    with serving(_test_app(paths), sock_path) as server:
        try:
            raise ConnectionResetError(104, "Connection reset by peer")
        except ConnectionResetError:
            server.handle_error(None, None)
        err = capsys.readouterr().err
        assert err == "apid: the client hung up before its response was sent\n"
        try:
            raise RuntimeError("a real fault")
        except RuntimeError:
            server.handle_error(None, None)
        err = capsys.readouterr().err
        assert "Traceback" in err and "RuntimeError: a real fault" in err
