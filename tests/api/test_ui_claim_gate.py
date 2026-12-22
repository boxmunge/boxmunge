# SPDX-License-Identifier: Apache-2.0
"""The gate service: a passkey sign-in claims the dashboard; off refuses sign-in and screens."""
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from boxmunge import ui_claim
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.ui_api import UiService
from boxmunge.api.webauthn import VerificationError, decode
from tests.api import test_plugin_authorization as shared
from tests.api import test_walls as walls

system = shared.system
screens, screen_keys = walls.screens, walls.screen_keys
LOGIN = {"host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1"}


def sign_in(service, device, counter=2):
    options = service.call("login.start", dict(LOGIN))
    response = device.response(decode(options["publicKey"]["challenge"]), rp=shared.RP, counter=counter)
    return service.call("login.complete", {**LOGIN, "id": options["id"], "response": response})


def test_a_passkey_sign_in_claims_the_window(system, paths):
    _, auth, device, _, _ = system
    ui_claim.open_window(paths, now=datetime.now(timezone.utc) - timedelta(hours=23))
    assert sign_in(UiService(auth), device)["code"]
    assert ui_claim.read(paths)["state"] == ui_claim.CLAIMED
    # Claimed for good: the tick after the deadline changes nothing.
    assert not ui_claim.expire(paths, now=datetime.now(timezone.utc) + timedelta(hours=2))
    assert ui_claim.read(paths)["state"] == ui_claim.CLAIMED


def test_a_status_screen_session_is_not_a_claim(screens, paths):
    ui_claim.open_window(paths)
    result = walls.create(screens)
    code = parse_qs(urlsplit(result["url"]).query)["code"][0]
    service = UiService(screens[1])
    secret = service.call("wall.exchange", {"host": "ui.example.com", "code": code, 'address': '203.0.113.9'})["session"]
    service.call("wall.check", {"host": "ui.example.com", "session": secret, 'address': '203.0.113.9'})
    assert ui_claim.read(paths)["state"] == ui_claim.OPEN
    # Once off, the screen is refused too.
    ui_claim.expire(paths, now=datetime.now(timezone.utc) + ui_claim.WINDOW)
    with pytest.raises(ActionError, match="switched off") as refused:
        service.call("wall.check", {"host": "ui.example.com", "session": secret, 'address': '203.0.113.9'})
    assert refused.value.code == ErrorCode.UNAVAILABLE
    assert "turned off by the owner" not in str(refused.value)
    assert str(refused.value) == "The dashboard is switched off. The owner can switch it on again with `ui enable`."
    assert "ui.example.com" not in str(refused.value) and "--host" not in str(refused.value)
    with pytest.raises(ActionError):
        service.call("wall.exchange", {"host": "ui.example.com", "code": code, 'address': '203.0.113.9'})
    # The pairing survives: after a re-enable the same session is admitted again.
    ui_claim.open_window(paths)
    service.call("wall.check", {"host": "ui.example.com", "session": secret, 'address': '203.0.113.9'})


def test_off_refuses_sign_in_and_reads_the_record_after_a_restart(system, paths):
    _, auth, device, _, _ = system
    ui_claim.open_window(paths, now=datetime.now(timezone.utc) - timedelta(hours=25))
    assert ui_claim.expire(paths)
    # A new service (an apid restart) reads the same on-disk record.
    service = UiService(auth)
    with pytest.raises(VerificationError, match="switched off.*ui enable"):
        service.call("login.start", dict(LOGIN))
    # Off is light: passkeys are still enrolled.
    assert auth.ceremonies.keys.listing_for_gate()


def test_a_sign_in_that_finishes_after_switch_off_is_refused(system, paths):
    _, auth, device, _, _ = system
    ui_claim.open_window(paths, now=datetime.now(timezone.utc) - timedelta(hours=25))
    service = UiService(auth)
    options = service.call("login.start", dict(LOGIN))
    assert ui_claim.expire(paths)
    response = device.response(decode(options["publicKey"]["challenge"]), rp=shared.RP, counter=2)
    with pytest.raises(VerificationError, match="switched off"):
        service.call("login.complete", {**LOGIN, "id": options["id"], "response": response})
    assert ui_claim.read(paths)["state"] == ui_claim.OFF


def test_a_claim_needs_only_ui_state_writable(system, paths):
    """The gate's apid unit may write config/ui-state and nothing else under config/."""
    _, auth, device, _, _ = system
    ui_claim.open_window(paths)
    config = paths.config.stat().st_mode
    paths.config.chmod(0o555)   # read-only config/, as ProtectSystem=strict leaves it
    try:
        assert sign_in(UiService(auth), device)["code"]
    finally:
        paths.config.chmod(config)
    assert ui_claim.read(paths)["state"] == ui_claim.CLAIMED


@pytest.mark.parametrize("name,params", [
    ("session.check", {"host": "ui.example.com", "session": "x" * 43}),
    ("enroll.options", {"id": "x", "token": "y"}),
    ("enroll.complete", {"id": "x", "token": "y", "response": {}}),
    ("approval.options", {"id": "x"}),
    ("approval.complete", {"id": "x", "address": "192.0.2.1", "response": {}}),
    ("session.exchange", {"host": "ui.example.com", "code": "x", "nonce_hash": "0" * 64}),
])
def test_off_is_complete(system, paths, name, params):
    _, auth, _, _, _ = system
    ui_claim.open_window(paths, now=datetime.now(timezone.utc) - timedelta(hours=25))
    assert ui_claim.expire(paths)
    with pytest.raises(VerificationError, match="switched off"):
        UiService(auth).call(name, params)
    assert UiService(auth).call("appearance.get", {})   # the sign-in page can still say why


def test_an_unreadable_record_is_refused_in_plain_words(system, paths):
    import json
    from boxmunge.api.ui_api import GateApiApp, STATE_REFUSAL
    invoker, auth, _, _, _ = system
    ui_claim.open_window(paths)
    (paths.config / "ui-state" / "ui-claim.json").write_text("{}")
    status, body = GateApiApp(invoker.paths, UiService(auth)).handle(
        "POST", "/v1/gate/login.start", json.dumps(LOGIN).encode())
    assert status == 403 and body["error"]["message"] == STATE_REFUSAL


def test_no_record_is_claimed(system, paths):
    _, auth, device, _, _ = system
    assert sign_in(UiService(auth), device)["code"]
    assert ui_claim.read(paths) is None
