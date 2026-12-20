# SPDX-License-Identifier: Apache-2.0
"""A failed sign-in is audited with a fixed reason code, never with credential data."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import ui_claim
from boxmunge.api.login_challenges import LIFETIME
from boxmunge.api.result import ActionError
from boxmunge.api.ui_api import GateApiApp, UiService
from boxmunge.api.webauthn import ChallengeExpired, VerificationError, decode, encode
from tests.api import test_plugin_authorization as shared

system = shared.system
LOGIN = {"host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1"}
REASONS = {"expired_challenge", "bad_signature", "unknown_credential", "wrong_origin", "claim_off", "other"}


def start(service):
    options = service.call("login.start", dict(LOGIN))
    return options, decode(options["publicKey"]["challenge"])


def failed_reasons(paths):
    records = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    return [r["params"].get("reason") for r in records
            if r["action"] == "ui.login_complete" and r["outcome"] == "failed"]


def complete(service, options, response):
    return service.call("login.complete", {**LOGIN, "id": options["id"], "response": response})


def test_expired_challenge(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, challenge = start(service)
    auth.ceremonies.logins.clock = lambda: 10**12
    with pytest.raises(ChallengeExpired):
        complete(service, options, device.response(challenge, rp=shared.RP, counter=2))
    assert failed_reasons(paths) == ["expired_challenge"]


def test_expiry_is_flagged_to_the_gate_but_other_refusals_are_not(system):
    _, auth, device, _, _ = system
    service = UiService(auth)
    app = GateApiApp(None, service)
    options, challenge = start(service)
    auth.ceremonies.logins.clock = lambda: 10**12
    body = json.dumps({**LOGIN, "id": options["id"], "response": {}}).encode()
    with pytest.raises(ActionError) as expired:
        app._route("POST", "/v1/gate/login.complete", body)
    assert expired.value.details == {"reason": "challenge_expired"}
    body = json.dumps({**LOGIN, "id": "garbage", "response": {}}).encode()
    with pytest.raises(ActionError) as other:
        app._route("POST", "/v1/gate/login.complete", body)
    assert other.value.details is None


def test_bad_signature(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, challenge = start(service)
    response = device.response(challenge, rp=shared.RP, counter=2)
    sig = bytearray(decode(response["signature"]))
    sig[-1] ^= 1
    with pytest.raises(VerificationError):
        complete(service, options, {**response, "signature": encode(bytes(sig))})
    assert failed_reasons(paths) == ["bad_signature"]


def test_wrong_origin(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, challenge = start(service)
    with pytest.raises(VerificationError):
        complete(service, options, device.response(challenge, rp=shared.RP, counter=2, origin="https://evil.example.com"))
    assert failed_reasons(paths) == ["wrong_origin"]


def test_unknown_credential(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, challenge = start(service)
    response = device.response(challenge, rp=shared.RP, counter=2)
    with pytest.raises(VerificationError):
        complete(service, options, {**response, "rawId": encode(b"not-enrolled")})
    assert failed_reasons(paths) == ["unknown_credential"]


def test_claim_switched_off_mid_login(system, paths, monkeypatch):
    _, auth, device, _, _ = system
    ui_claim.open_window(paths, now=datetime.now(timezone.utc) - timedelta(hours=25))
    service = UiService(auth)
    options, challenge = start(service)
    assert ui_claim.expire(paths)
    # The entry check passed a moment earlier; the window closes before the claim is taken.
    monkeypatch.setattr(ui_claim, "is_off", lambda _paths: False)
    with pytest.raises(VerificationError):
        complete(service, options, device.response(challenge, rp=shared.RP, counter=2))
    assert failed_reasons(paths) == ["claim_off"]


def test_anything_else_is_other_and_nothing_sensitive_is_logged(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, challenge = start(service)
    response = device.response(challenge, rp=shared.RP, counter=2)
    with pytest.raises(VerificationError):
        complete(service, options, {**response, "authenticatorData": "!!"})
    assert failed_reasons(paths) == ["other"]
    text = paths.audit_log.read_text()
    for secret in (options["id"], response["signature"], response["clientDataJSON"], response["authenticatorData"]):
        assert secret not in text
    assert set(failed_reasons(paths)) <= REASONS


def test_foreign_exceptions_with_a_reason_attribute_audit_as_other(system, paths, monkeypatch):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options, _ = start(service)
    boom = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")
    assert not isinstance(boom.reason, type(None))  # a str, but not one of ours
    monkeypatch.setattr(auth.ceremonies, "complete", lambda *a, **k: (_ for _ in ()).throw(boom))
    with pytest.raises(UnicodeDecodeError):
        complete(service, options, {})
    assert failed_reasons(paths) == ["other"]
    odd = ValueError("x")
    odd.reason = {"not": "a string"}
    monkeypatch.setattr(auth.ceremonies, "complete", lambda *a, **k: (_ for _ in ()).throw(odd))
    with pytest.raises(ValueError):
        complete(service, options, {})
    assert failed_reasons(paths) == ["other", "other"]
