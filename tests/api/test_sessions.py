# SPDX-License-Identifier: Apache-2.0
from concurrent.futures import ThreadPoolExecutor

import pytest

from boxmunge.api.sessions import ABSOLUTE, IDLE, Sessions, digest, make_proof
from boxmunge.api.webauthn import VerificationError

KEY = b"k" * 32


@pytest.fixture
def service(paths):
    now = [1000]
    active = [True]
    store = Sessions(paths, KEY, credential_active=lambda _: active[0], clock=lambda: now[0])
    code = store.issue_code("credential", "ui.example.com", "0" * 64)
    session = store.exchange(code, "ui.example.com", "0" * 64)
    return store, now, active, session


def test_host_bound_code_is_single_use(service):
    store, _, _, _ = service
    code = store.issue_code("credential", "ui.example.com", "0" * 64)
    with pytest.raises(VerificationError):
        store.exchange(code, "other.example.com", "0" * 64)
    store.exchange(code, "ui.example.com", "0" * 64)
    with pytest.raises(VerificationError):
        store.exchange(code, "ui.example.com", "0" * 64)


@pytest.mark.parametrize("alter", ["plugin", "key", "tamper", "expired", "future"])
def test_bad_proofs_refused(service, alter):
    store, now, _, session = service
    proof = make_proof(b"x" * 32 if alter == "key" else KEY, session, "dashboard", now=now[0])
    if alter == "tamper":
        proof = "X" + proof[1:]
    if alter == "expired":
        now[0] += 60
    if alter == "future":
        now[0] -= 1
    with pytest.raises(VerificationError):
        store.consume(proof, "other" if alter == "plugin" else "dashboard")


def test_proof_is_single_use_across_instances(service, paths):
    store, now, _, session = service
    second = Sessions(paths, KEY, credential_active=lambda _: True, clock=lambda: now[0])
    proof = make_proof(KEY, session, "dashboard", now=now[0])
    assert store.consume(proof, "dashboard")["session"] == digest(session)
    with pytest.raises(VerificationError):
        second.consume(proof, "dashboard")


def test_simultaneous_replay_is_serialized(service):
    store, now, _, session = service
    proof = make_proof(KEY, session, "dashboard", now=now[0])
    def consume(_):
        try:
            store.consume(proof, "dashboard")
            return True
        except VerificationError:
            return False
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(consume, range(2))).count(True) == 1


@pytest.mark.parametrize("revoke", ["logout", "key", "idle", "absolute"])
def test_live_revocation_and_expiry(service, revoke):
    store, now, active, session = service
    if revoke == "logout":
        store.revoke(session)
    elif revoke == "key":
        active[0] = False
    elif revoke == "idle":
        now[0] += IDLE
    else:
        for _ in range(14):
            now[0] += 11 * 60 * 60
            store.touch(session, "ui.example.com")
        now[0] = 1000 + ABSOLUTE
    with pytest.raises(VerificationError):
        store.consume(make_proof(KEY, session, "dashboard", now=now[0]), "dashboard")


def test_consuming_proof_does_not_refresh_idle(service):
    store, now, _, session = service
    now[0] += IDLE - 1
    store.consume(make_proof(KEY, session, "dashboard", now=now[0]), "dashboard")
    now[0] += 1
    with pytest.raises(VerificationError):
        store.active_id(digest(session))


def test_failed_persistence_does_not_accept_proof(service, monkeypatch):
    store, now, _, session = service
    def fail(_):
        raise OSError("disk full")
    monkeypatch.setattr(store, "_write", fail)
    with pytest.raises(OSError, match="disk full"):
        store.consume(make_proof(KEY, session, "dashboard", now=now[0]), "dashboard")


def test_login_code_requires_its_browser_binding(service):
    store, _, _, _ = service
    code = store.issue_code("credential", "ui.example.com", "a" * 64)
    with pytest.raises(VerificationError):
        store.exchange(code, "ui.example.com", "b" * 64)
    session = store.exchange(code, "ui.example.com", "a" * 64)
    assert session
    with pytest.raises(VerificationError):
        store.exchange(code, "ui.example.com", "a" * 64)


def test_operator_can_list_and_revoke_a_session_by_public_id(service):
    from boxmunge.api.principal import Principal
    store, _, _, session = service
    operator = Principal.operator()
    records = store.listing(operator)
    assert [record["id"] for record in records] == [digest(session)]
    store.revoke_id(operator, records[0]["id"])
    with pytest.raises(VerificationError):
        store.touch(session, "ui.example.com")
    with pytest.raises(VerificationError):
        store.listing(Principal.plugin("dashboard"))


def test_unbound_older_codes_are_retired_without_losing_live_sessions(service):
    store, now, _, session = service
    doc = store._read()
    doc["codes"][digest("older-code")] = {"credential": "credential", "host": "ui.example.com", "expires": now[0] + 60}
    store._write(doc)
    with pytest.raises(VerificationError):
        store.exchange("older-code", "ui.example.com", "a" * 64)
    assert store.touch(session, "ui.example.com")
    assert not store._read()["codes"]


@pytest.fixture
def writes(service, monkeypatch):
    store = service[0]
    count = [0]
    original = store._write

    def counting(doc):
        count[0] += 1
        original(doc)
    monkeypatch.setattr(store, "_write", counting)
    return count


def test_touch_writes_once_per_minute(service, writes):
    store, now, _, session = service
    for step in range(20):
        now[0] = 1000 + step
        store.touch(session, "ui.example.com")
    assert writes[0] == 0
    now[0] = 1000 + 60
    store.touch(session, "ui.example.com")
    store.touch(session, "ui.example.com")
    assert writes[0] == 1
    now[0] = 1000 + 121
    store.touch(session, "ui.example.com")
    assert writes[0] == 2


def test_revocation_refused_on_next_touch_without_a_write_due(service, writes):
    store, now, active, session = service
    store.touch(session, "ui.example.com")
    store.revoke(session)
    with pytest.raises(VerificationError):
        store.touch(session, "ui.example.com")
    code = store.issue_code("credential", "ui.example.com", "0" * 64)
    other = store.exchange(code, "ui.example.com", "0" * 64)
    store.touch(other, "ui.example.com")
    active[0] = False
    with pytest.raises(VerificationError):
        store.touch(other, "ui.example.com")


def test_touch_still_enforces_host_binding(service):
    store, _, _, session = service
    with pytest.raises(VerificationError):
        store.touch(session, "other.example.com")


def test_idle_boundary_with_throttled_touch(service):
    store, now, _, session = service
    now[0] = 1000 + IDLE - 60
    store.touch(session, "ui.example.com")  # valid, records seen
    now[0] = 1000 + IDLE - 1
    store.touch(session, "ui.example.com")  # throttled; still valid
    now[0] = 1000 + IDLE - 60 + IDLE
    with pytest.raises(VerificationError):
        store.touch(session, "ui.example.com")


def test_idle_session_just_over_twelve_hours_refused(service):
    store, now, _, session = service
    now[0] = 1000 + IDLE - 1
    store.touch(session, "ui.example.com")
    now[0] = 1000 + IDLE
    # seen was refreshed at IDLE-1 (>60s old), so this is idle for 1s only
    store.touch(session, "ui.example.com")
    now[0] = 1000 + IDLE + IDLE
    with pytest.raises(VerificationError):
        store.touch(session, "ui.example.com")


def test_concurrent_touches_all_succeed_with_one_write(service, writes):
    store, now, _, session = service
    now[0] = 1000 + 61
    with ThreadPoolExecutor(20) as pool:
        results = list(pool.map(lambda _: store.touch(session, "ui.example.com"), range(20)))
    assert all(r["session"] == digest(session) for r in results)
    assert writes[0] == 1
