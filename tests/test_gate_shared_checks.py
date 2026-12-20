# SPDX-License-Identifier: Apache-2.0
"""A page's asset burst on one cookie costs one apid check, never a 503.

Apid serialises session and screen checks on its session-store lock, so the
fake apid here does too: forty separate checks at 0.2 s each would outlast the
gate's 3 s slot wait, which is how an owner's first dashboard load failed.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from gate.app import BUSY_TEXT, Gate
from tests.gate_headers import MessageGate
from gate.security import wall_cookie
from tests.test_gate import KEY, TOKEN, headers

HOST = "ui.example.com"
OWNER = "o" * 43
SCREEN = "w" * 43
BURST = 40
WALL = {"layout": "office", "project": None, "plugin": "dashboard", "expires": "2030-06-17T12:34:56Z"}


class SerialApid:
    """Answers one check at a time, holding each until the whole burst is in."""

    def __init__(self, burst, *, hold=.2, answer=None):
        self.lock, self.calls, self.burst, self.hold = threading.Lock(), [], burst, hold
        self.entered, self.entered_lock = 0, threading.Lock()
        self.answer = answer

    def arrive(self):
        with self.entered_lock:
            self.entered += 1

    def __call__(self, operation, params):
        with self.lock:
            self.calls.append((operation, params["session"]))
            until = time.monotonic() + 5
            while self.entered < self.burst and time.monotonic() < until:
                time.sleep(.01)
            time.sleep(self.hold)  # stragglers reach the shared call
            if isinstance(self.answer, Exception):
                raise self.answer
            return dict(WALL) if operation == "wall.check" else {"plugin": "dashboard"}


def make_gate(apid):
    return MessageGate({"auth_host": "auth.example.com", "hosts": {HOST: "dashboard"}}, apid, KEY, TOKEN)


def owner_request():
    return {**headers(HOST), "Cookie": "__Host-boxmunge-session=" + OWNER}


def screen_request():
    screen = wall_cookie(KEY, HOST, SCREEN).split(";", 1)[0]
    return {**headers(HOST), "Cookie": screen, "X-Forwarded-Uri": "/wall/main.js", "X-Forwarded-Method": "GET"}


def burst(gate, apid, request, count=BURST):
    def load(_):
        apid.arrive()
        return gate.handle("GET", "/forward-auth", request(), b"")
    with ThreadPoolExecutor(max_workers=count) as pool:
        return list(pool.map(load, range(count)))


def test_forty_owner_asset_checks_share_one_apid_call():
    apid = SerialApid(BURST)
    gate = make_gate(apid)
    results = burst(gate, apid, owner_request)
    assert [status for status, _, _ in results] == [200] * BURST
    assert all("X-Boxmunge-Session-Proof" in result for _, result, _ in results)
    assert len({result["X-Boxmunge-Session-Proof"] for _, result, _ in results}) == BURST  # one proof each
    assert apid.calls == [("session.check", OWNER)]
    assert gate.auth_slots._value == 4 and not gate._checks._calls


def test_thirty_screen_asset_checks_share_one_apid_call():
    apid = SerialApid(30)
    gate = make_gate(apid)
    results = burst(gate, apid, screen_request, 30)
    assert [status for status, _, _ in results] == [200] * 30
    assert all(result["X-Boxmunge-Wall"] == "office" and "X-Boxmunge-Session-Proof" not in result
               for _, result, _ in results)
    assert apid.calls == [("wall.check", SCREEN)]
    assert gate.wall_slots._value == 4 and not gate._checks._calls


def test_owner_and_screen_and_other_cookies_never_share_a_check():
    apid = SerialApid(0, hold=0)
    gate = make_gate(apid)
    other = {**headers(HOST), "Cookie": "__Host-boxmunge-session=" + "p" * 43}
    with ThreadPoolExecutor(max_workers=3) as pool:
        statuses = [f.result()[0] for f in (pool.submit(gate.handle, "GET", "/forward-auth", r, b"")
                                            for r in (owner_request(), other, screen_request()))]
    assert statuses == [200, 200, 200]
    assert sorted(apid.calls) == [("session.check", OWNER), ("session.check", "p" * 43), ("wall.check", SCREEN)]


def test_a_revoked_session_fails_on_the_next_request():
    answers = [{"plugin": "dashboard"}]
    def apid(operation, params):
        if isinstance(answers[0], Exception):
            raise answers[0]
        return answers[0]
    gate = make_gate(apid)
    assert gate.handle("GET", "/forward-auth", owner_request(), b"")[0] == 200
    answers[0] = ValueError("Your session ended or its passkey was removed. Sign in again.")
    # No check outlives its call: revocation latency is zero.
    assert gate.handle("GET", "/forward-auth", owner_request(), b"")[0] == 401


@pytest.mark.parametrize("error, status", [(ValueError("Your session ended."), 401), (OSError("apid down"), 503)])
def test_a_failed_check_reaches_every_waiter_and_is_not_kept(error, status):
    apid = SerialApid(BURST, answer=error)
    gate = make_gate(apid)
    results = burst(gate, apid, owner_request)
    assert {code for code, _, _ in results} == {status}
    assert len(apid.calls) == 1
    apid.answer, apid.burst = None, 0
    assert gate.handle("GET", "/forward-auth", owner_request(), b"")[0] == 200
    assert len(apid.calls) == 2


def test_a_failed_owner_check_still_falls_back_to_the_screen_cookie():
    def apid(operation, params):
        if operation == "session.check":
            raise ValueError("Your session ended.")
        return dict(WALL)
    gate = make_gate(apid)
    request = screen_request()
    request["Cookie"] += "; __Host-boxmunge-session=" + OWNER
    status, result, _ = gate.handle("GET", "/forward-auth", request, b"")
    assert status == 200 and result["X-Boxmunge-Wall"] == "office" and "X-Boxmunge-Session-Proof" not in result


def test_a_forward_auth_that_still_runs_out_explains_itself(monkeypatch):
    monkeypatch.setattr("gate.app.APID_SLOT_WAIT", .1)
    gate = make_gate(lambda *a: {"plugin": "dashboard"})
    for _ in range(4):
        gate.auth_slots.acquire()
    status, result, body = gate.handle("GET", "/forward-auth", owner_request(), b"")
    assert (status, result, body) == (503, {"Retry-After": "3"}, BUSY_TEXT)
    assert b"busy" in body and b"reload" in body


def test_a_waiter_gives_up_with_the_busy_text_when_the_shared_call_stalls(monkeypatch):
    monkeypatch.setattr("gate.app.SHARED_CHECK_WAIT", .2)
    release = threading.Event()
    gate = make_gate(lambda *a: (release.wait(5), {"plugin": "dashboard"})[1])
    with ThreadPoolExecutor(max_workers=2) as pool:
        leader = pool.submit(gate.handle, "GET", "/forward-auth", owner_request(), b"")
        until = time.monotonic() + 3
        while not gate._checks._calls and time.monotonic() < until:
            time.sleep(.01)
        assert gate.handle("GET", "/forward-auth", owner_request(), b"")[0] == 503
        release.set()
        assert leader.result(timeout=5)[0] == 200
