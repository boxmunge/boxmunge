# SPDX-License-Identifier: Apache-2.0
import json
from dataclasses import replace

import pytest

from boxmunge.api import passkeys, webauthn as wa
from boxmunge.api.principal import Principal, Tier
from tests.api.software_authenticator import Authenticator, cbor

RP = "auth.box.example.com"
CHALLENGE = bytes(range(32))


@pytest.fixture(params=[-7, -8, -257], ids=["ES256", "Ed25519", "RS256"])
def device(request):
    return Authenticator(request.param)


def registered(device, counter=1):
    return wa.registration(device.response(CHALLENGE, registering=True, counter=counter), CHALLENGE, RP)


def test_registration_and_assertion(device):
    key = registered(device)
    assert key.algorithm == device.algorithm and "PUBLIC KEY" in key.public_key
    assert wa.assertion(device.response(CHALLENGE, counter=2), CHALLENGE, RP, key) == 2


@pytest.mark.parametrize("change", ["challenge", "origin", "rp", "uv", "up", "type", "signature", "id", "counter", "crossOrigin", "duplicate"])
def test_assertion_rejects_every_binding_failure(device, change):
    key = registered(device)
    kwargs = {"counter": 2}
    if change == "origin":
        kwargs["origin"] = "https://dashboard.box.example.com"
    if change == "rp":
        kwargs["rp"] = "box.example.com"
    if change == "uv":
        kwargs["flags"] = 1
    if change == "up":
        kwargs["flags"] = 4
    if change == "type":
        kwargs["kind"] = "webauthn.create"
    if change == "counter":
        kwargs["counter"] = 1
    response = device.response(CHALLENGE, **kwargs)
    if change == "challenge":
        response = device.response(bytes(32), counter=2)
    if change == "signature":
        response["signature"] = wa.encode(b"wrong signature")
    if change == "id":
        response["rawId"] = wa.encode(b"another credential")
    if change in ("crossOrigin", "duplicate"):
        client = json.loads(wa.decode(response["clientDataJSON"]))
        if change == "crossOrigin":
            client["crossOrigin"] = True
            raw = json.dumps(client).encode()
        else:
            raw = (json.dumps(client)[:-1] + ',"origin":"https://other.example.com"}').encode()
        response["clientDataJSON"] = wa.encode(raw)
    with pytest.raises(wa.VerificationError):
        wa.assertion(response, CHALLENGE, RP, key)


def test_zero_counter_authenticators_are_supported(device):
    key = registered(device, counter=0)
    assert wa.assertion(device.response(CHALLENGE, counter=0), CHALLENGE, RP, key) == 0


@pytest.mark.parametrize("raw", [b"\xbf", b"\xa2\x01\x01\x01\x01", b"\xa1\x03\x20", b"\xa1\x03\x3a", b"\xff", b"\xa1\x18\x01\x01"])
def test_malformed_cose_maps_are_refused(raw):
    with pytest.raises(wa.VerificationError):
        wa.cose_spki(raw)


def test_mismatched_algorithm_curve_and_extra_fields_are_refused(device):
    for changes in ({3: -999}, {1: 42}, {-1: 99}, {42: b"extra"}):
        with pytest.raises(wa.VerificationError):
            wa.cose_spki(cbor({**device.cose, **changes}))


def test_cose_algorithm_cannot_be_substituted_at_assertion(device):
    key = replace(registered(device), algorithm=123)
    with pytest.raises(wa.VerificationError, match="algorithm"):
        wa.assertion(device.response(CHALLENGE, counter=2), CHALLENGE, RP, key)


def test_store_counter_is_synced_before_success_and_never_regresses(paths, device, monkeypatch):
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    store = passkeys.PasskeyStore(paths)
    store.add(Principal.operator(), registered(device), "phone")
    response = device.response(CHALLENGE, counter=2)
    assert store.verify(response, CHALLENGE, RP).counter == 2
    assert store._read()[0]["counter"] == 2
    with pytest.raises(wa.VerificationError, match="counter"):
        store.verify(response, CHALLENGE, RP)
    assert store.listing(Principal.operator())[0]["label"] == "phone"
    for principal in (Principal.agent("test"), Principal.plugin("test", Tier.OPERATE), Principal.gate()):
        with pytest.raises(wa.VerificationError, match="operator"):
            store.remove(principal, wa.encode(device.id))


def test_counter_write_failure_does_not_verify_the_assertion(paths, device, monkeypatch):
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)
    paths.audit_log.parent.mkdir(parents=True, exist_ok=True)
    paths.audit_log.touch()
    store = passkeys.PasskeyStore(paths)
    store.add(Principal.operator(), registered(device), "phone")
    def failed(*args):
        raise OSError("injected fsync failure")
    monkeypatch.setattr(store, "_write", failed)
    with pytest.raises(OSError, match="fsync failure"):
        store.verify(device.response(CHALLENGE, counter=2), CHALLENGE, RP)
    assert store._read()[0]["counter"] == 1
