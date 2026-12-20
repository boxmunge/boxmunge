# SPDX-License-Identifier: Apache-2.0
"""A page's parallel asset loads queue for capacity; access records stay whole."""
import http.client
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import pytest

from gate.app import Server, UpstreamBusy
from tests.gate_headers import MessageGate
from tests.test_gate import KEY, TOKEN, Gate, headers

SESSION = {"Cookie": "__Host-boxmunge-session=" + "s" * 43}


def held_apid(hold):
    def apid(operation, params):
        time.sleep(hold)
        return {"plugin": "dashboard"}
    return apid


def dashboard_gate(apid):
    return MessageGate({"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"}},
                apid, KEY, TOKEN)


def test_a_page_fan_out_of_24_session_checks_all_succeed():
    gate = dashboard_gate(held_apid(.05))
    request = {**headers("ui.example.com"), **SESSION}
    with ThreadPoolExecutor(max_workers=24) as pool:
        results = list(pool.map(lambda _: gate.handle("GET", "/forward-auth", request, b""), range(24)))
    assert [status for status, _, _ in results] == [200] * 24
    assert gate.auth_slots._value == 4


def test_overflow_past_the_ceiling_waits_for_a_slot_then_runs_out(monkeypatch):
    release = threading.Event()
    gate = dashboard_gate(lambda *a: (release.wait(5), {"plugin": "dashboard"})[1])
    with ThreadPoolExecutor(max_workers=9) as pool:
        holders = [pool.submit(gate._apid, "session.check", {}) for _ in range(4)]
        until = time.monotonic() + 3
        while gate.auth_slots._value and time.monotonic() < until:
            time.sleep(.01)
        waiter = pool.submit(gate._apid, "session.check", {})
        time.sleep(.3)
        assert not waiter.done()  # queued, not refused
        release.set()
        assert waiter.result(timeout=3) == {"plugin": "dashboard"}
        for holder in holders:
            holder.result(timeout=3)
    # A ceiling still full after the wait is refused.
    monkeypatch.setattr("gate.app.APID_SLOT_WAIT", .2)
    for _ in range(4):
        gate.auth_slots.acquire()
    started = time.monotonic()
    with pytest.raises(UpstreamBusy):
        gate._apid("session.check", {})
    assert time.monotonic() - started >= .2


def test_forward_listener_serves_a_24_connection_burst(monkeypatch, tmp_path):
    log = os.open(tmp_path / "access.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    monkeypatch.setattr("gate.app.ACCESS_LOG_FD", log, raising=False)
    gate = dashboard_gate(held_apid(.05))
    with ExitStack() as cleanup:
        cleanup.callback(os.close, log)
        server = cleanup.enter_context(Server(("127.0.0.1", 0), gate, forward_only=True))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        cleanup.callback(worker.join, 3)
        cleanup.callback(server.shutdown)
        ready = threading.Barrier(24)
        def load(_):
            client = http.client.HTTPConnection(*server.server_address, timeout=10)
            try:
                ready.wait(timeout=5)
                client.request("GET", "/forward-auth", headers={**headers("ui.example.com"), **SESSION})
                return client.getresponse().status
            finally:
                client.close()
        with ThreadPoolExecutor(max_workers=24) as pool:
            assert list(pool.map(load, range(24))) == [200] * 24


class InterleavingStdout:
    """A pipe-like text stream: each write lands on its own, other threads may run between."""

    def __init__(self, fd):
        self.fd = fd

    def write(self, text):
        os.write(self.fd, text.encode())
        time.sleep(.001)
        return len(text)

    def flush(self):
        pass


def test_concurrent_access_records_are_one_json_line_each(monkeypatch, tmp_path):
    path = tmp_path / "access.log"
    log = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    monkeypatch.setattr("gate.app.ACCESS_LOG_FD", log, raising=False)
    monkeypatch.setattr("sys.stdout", InterleavingStdout(log))
    gate = dashboard_gate(lambda *a: {"plugin": "dashboard"})
    try:
        with ExitStack() as cleanup:
            server = cleanup.enter_context(Server(("127.0.0.1", 0), gate, forward_only=True))
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            cleanup.callback(worker.join, 3)
            cleanup.callback(server.shutdown)
            def load(index):
                client = http.client.HTTPConnection(*server.server_address, timeout=10)
                try:
                    client.request("GET", f"/forward-auth?code=secret{index}",
                                   headers={**headers("ui.example.com"), **SESSION})
                    return client.getresponse().status
                finally:
                    client.close()
            with ThreadPoolExecutor(max_workers=8) as pool:
                assert set(pool.map(load, range(64))) == {200}
    finally:
        os.close(log)
    lines = path.read_text().splitlines()
    assert len(lines) == 64
    records = [json.loads(line) for line in lines]
    assert {record["request"]["uri"] for record in records} == {"/forward-auth"}
    assert all(set(record) == {"logger", "ts", "status", "request"} for record in records)


def test_an_oversized_request_is_still_logged_as_one_short_line(monkeypatch):
    from gate import app
    read, write = os.pipe()
    monkeypatch.setattr(app, "ACCESS_LOG_FD", write)
    try:
        app.access_log(404, {"Host": "é" * 256, "X-Real-IP": "192.0.2.1"}, "GET", "/" + "é" * 2047)
        os.close(write)
        data = os.read(read, 65536)
    finally:
        os.close(read)
    assert data.endswith(b"\n") and data.count(b"\n") == 1 and len(data) <= app.ACCESS_LOG_MAX
    record = json.loads(data)
    assert record["status"] == 404 and record["request"]["uri"].startswith("/é")
