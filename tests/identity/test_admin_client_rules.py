# SPDX-License-Identifier: Apache-2.0
"""The admin client's prose-only rules (contract §6.5-6.7) and its transport bounds.

The schemas allow what these rules refuse, so each is driven by tampering with
an otherwise valid fake IdP answer (or our own request), and the transport is
driven by a real Unix socket that answers too much, or too slowly."""
from __future__ import annotations

import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from boxmunge.identity import admin_client
from boxmunge.identity.admin_client import AdminClient, IdentityRefusal, NoAnswer, UnixSocketTransport
from tests.identity.fake_idp import FakeIdp
from tests.identity.idp_fixtures import apply_args
from tests.identity.test_null_counts import Tampering


@pytest.fixture
def fake():
    fake = FakeIdp()
    AdminClient(fake).call("realm.apply", apply_args(expected=0, with_brand=False))
    return fake


def _refused(fake, tamper, op="realm.status", args=None) -> str:
    with pytest.raises(IdentityRefusal) as caught:
        AdminClient(Tampering(fake, tamper)).call(op, {"realm": "shop"} if args is None else args)
    assert caught.value.code == "internal"
    return str(caught.value)


@pytest.mark.parametrize("key", ["session", "roles", "clients", "users", "realm_admins", "keys"])
def test_status_null_on_a_ready_realm_is_refused(fake, key):
    assert f"/result/{key}" in _refused(fake, lambda r: r.update({key: None}))


def test_status_nested_nulls_the_contract_allows_pass(fake):
    def allowed(result):
        result["clients"][0]["secret_rotated_at"] = None
        result["clients"][0]["previous_secret_valid_until"] = None
    AdminClient(Tampering(fake, allowed)).call("realm.status", {"realm": "shop"})


@pytest.mark.parametrize("key", ["store_schema", "active_kid", "key_rotation_due_at"])
def test_health_null_on_a_ready_realm_is_refused(fake, key):
    def null(result):
        result["realms"][0][key] = None
    assert f"/result/realms/0/{key}" in _refused(fake, null, op="health", args={})


def test_health_nulls_allowed_while_awaiting_finalise(fake):
    def awaiting(result):
        result["realms"][0].update(state="awaiting_finalise", store_schema=None, active_kid=None)
    AdminClient(Tampering(fake, awaiting)).call("health", {})


def test_status_idle_longer_than_absolute_is_refused(fake):
    def longer(result):
        result["session"] = {"idle_seconds": 7200, "absolute_seconds": 3600}
    assert "idle_seconds is longer than absolute_seconds" in _refused(fake, longer)


def test_status_route_role_outside_client_roles_is_refused(fake):
    def ghost(result):
        result["roles"].append({"name": "ghost", "state": "active", "disabled_at": None, "assigned_users": 0})
        result["clients"][0]["gate_routes"][0]["roles"] = ["ghost"]
    text = _refused(fake, ghost)
    assert "/result/clients/0/gate_routes/0/roles" in text and "outside the client's allowed_roles" in text


@pytest.mark.parametrize("change, where", [
    (lambda s: s.update(session={"idle_seconds": 7200, "absolute_seconds": 3600}), "/args/spec/session"),
    (lambda s: s["clients"][0]["gate_routes"][0].update(roles=["editor"]), "/args/spec/clients/0/gate_routes"),
])
def test_our_own_apply_breaking_a_prose_rule_is_never_sent(fake, change, where):
    args = apply_args(expected=1, with_brand=False, mint=False)
    change(args["spec"])
    sent = len(fake.calls)
    with pytest.raises(ValueError, match=where):
        AdminClient(fake).call("realm.apply", args)
    assert len(fake.calls) == sent


# ---- the transport over a real socket -------------------------------------------

@pytest.fixture
def server():
    """A Unix socket whose answer each test scripts as `send(conn)`."""
    root = Path(tempfile.mkdtemp(prefix="bmidp", dir="/tmp"))   # short: AF_UNIX paths are capped
    path = str(root / "s")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)
    stop = threading.Event()

    def start(send):
        def serve():
            conn, _ = listener.accept()
            with conn:
                conn.recv(65536)
                try:
                    send(conn, stop)
                except OSError:
                    pass
        threading.Thread(target=serve, daemon=True).start()
        return UnixSocketTransport(path)
    yield start
    stop.set()
    listener.close()
    shutil.rmtree(root)


def test_an_oversized_answer_is_refused(server):
    def flood(conn, stop):
        chunk = b"x" * 65536
        while not stop.is_set():
            conn.sendall(chunk)
    transport = server(flood)
    with pytest.raises(IdentityRefusal, match="longer than 524,288 bytes"):
        transport.exchange(b'{"v":1}\n', 5.0)


def test_a_trickling_answer_is_cut_off_at_the_whole_deadline(server):
    """Each read gets a byte well inside the timeout; the exchange as a whole doesn't."""
    def trickle(conn, stop):
        while not stop.is_set():
            conn.sendall(b"x")
            time.sleep(0.05)
    transport = server(trickle)
    started = time.monotonic()
    with pytest.raises(socket.timeout):
        transport.exchange(b'{"v":1}\n', 0.5)
    assert time.monotonic() - started < 2.0


def test_a_slow_answer_is_an_internal_refusal_naming_the_op(server, monkeypatch):
    monkeypatch.setattr(admin_client, "DEFAULT_TIMEOUT", 0.3)
    transport = server(lambda conn, stop: stop.wait(5))
    with pytest.raises(IdentityRefusal) as caught:
        AdminClient(transport).call("ping", {})
    assert caught.value.code == "internal" and "didn't answer ping" in str(caught.value)


@pytest.mark.parametrize("op, args, seconds", [
    ("ping", {}, 10.0),
    ("export.snapshot", {"realm": "shop"}, 120.0),
    ("restore.finalise", {"realm": "shop"}, 900.0),
])
def test_ops_that_work_through_a_whole_store_get_longer(op, args, seconds):
    class Silent:
        def exchange(self, line, timeout):
            self.timeout = timeout
            raise socket.timeout
    silent = Silent()
    with pytest.raises(NoAnswer, match=f"didn't answer {op} within {seconds:g} seconds"):
        AdminClient(silent).call(op, args)
    assert silent.timeout == seconds


def test_a_connection_that_breaks_is_an_internal_refusal_saying_the_op_may_have_run():
    class Broken:
        def exchange(self, line, timeout):
            raise ConnectionResetError(54, "Connection reset by peer")
    with pytest.raises(NoAnswer, match="broke before it answered ping.*may or may not") as caught:
        AdminClient(Broken()).call("ping", {})
    assert caught.value.code == "internal"


@pytest.mark.parametrize("raw", [b"", b'{"v":1,"ok":tr'])
def test_an_answer_cut_short_is_no_answer(raw):
    class Cut:
        def exchange(self, line, timeout):
            return raw
    with pytest.raises(NoAnswer, match="is not a complete line"):
        AdminClient(Cut()).call("ping", {})
