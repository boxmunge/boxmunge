"""The body deadline, against a real gunicorn gthread worker and real sockets."""

import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

TESTS = Path(__file__).parent


@pytest.fixture(scope="module")
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        free = s.getsockname()[1]
    proc = subprocess.Popen(
        [sys.executable, "-m", "gunicorn", "--bind", f"127.0.0.1:{free}", "--workers", "1",
         "--worker-class", "gthread", "--threads", "4", "--no-control-socket", "--keep-alive", "10",
         "--chdir", str(TESTS), "probe_body_app:create_app()"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", free), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("the probe gunicorn did not start")
        yield free
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _read_response(s: socket.socket) -> bytes:
    reply = b""
    while not reply.endswith(b"}\n"):
        data = s.recv(4096)
        if not data:
            break
        reply += data
    return reply


def post(port: int, body: bytes, gap: float, chunk: int = 1) -> tuple[int, float]:
    """Send `body` `chunk` bytes at a time, `gap` seconds apart: the status and the time taken."""
    start = time.monotonic()
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        s.sendall(b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                  b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
        try:
            for i in range(0, len(body), chunk):
                s.sendall(body[i:i + chunk])
                time.sleep(gap)
        except OSError:
            pass  # the server gave up on us: its answer is still readable
        reply = _read_response(s)
    return int(reply.split(b" ", 2)[1]), time.monotonic() - start


def test_a_body_dripped_past_the_deadline_is_refused_when_the_deadline_passes(port):
    status, took = post(port, b"x" * 40, gap=0.5)
    assert status == 400
    assert took < 3.5


def test_a_body_dripped_slower_than_a_per_read_timeout_is_cut_off_too(port):
    status, took = post(port, b"x" * 40, gap=1.5)
    assert status == 400
    assert took < 5


def test_an_honest_small_body_is_accepted(port):
    assert post(port, b"x" * 40, gap=0.01)[0] == 200


def test_an_honest_large_body_is_accepted(port):
    assert post(port, b"x" * 4000, gap=0.001, chunk=10)[0] == 200


def test_a_finished_requests_timer_does_not_cut_a_later_request_on_the_connection(port):
    with socket.create_connection(("127.0.0.1", port), timeout=15) as s:
        request = b"POST /body HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcd"
        s.sendall(request)
        assert _read_response(s).startswith(b"HTTP/1.1 200")
        time.sleep(2.5)
        s.sendall(request)
        assert _read_response(s).startswith(b"HTTP/1.1 200")
