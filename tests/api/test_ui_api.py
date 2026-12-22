# SPDX-License-Identifier: Apache-2.0
import json

import pytest

from boxmunge.api.result import ActionError
from boxmunge.api.ui_api import GateApiApp, UiService
from boxmunge.api.webauthn import VerificationError, decode
from tests.api.test_plugin_authorization import RP

from tests.api import test_plugin_authorization as shared

system = shared.system


def test_gate_login_exchange_cookie_host_and_revocation(system):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options = service.call("login.start", {"host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1"})
    response = device.response(decode(options["publicKey"]["challenge"]), rp=RP, counter=2)
    result = service.call("login.complete", {"id": options["id"], "host": "ui.example.com", "nonce_hash": "0" * 64, "response": response, "address": "192.0.2.1"})
    session = service.call("session.exchange", {"host": "ui.example.com", "nonce_hash": "0" * 64, "code": result["code"]})["session"]
    assert service.call("session.check", {"host": "ui.example.com", "session": session})["plugin"] == "dashboard"
    service.call("session.logout", {"session": session})
    with pytest.raises(VerificationError):
        service.call("session.check", {"host": "ui.example.com", "session": session})


def test_gate_never_gets_key_material_or_general_actions(system):
    invoker, auth, _, _, _ = system
    app = GateApiApp(invoker.paths, UiService(auth))
    for method, path in (("GET", "/v1/actions"), ("POST", "/v1/actions/project.pause"), ("GET", "/v1/jobs/x")):
        status, body = app.handle(method, path, b"{}")
        assert status == 403 and not body["ok"]
    with pytest.raises(Exception, match="cannot read"):
        app.event_stream("/v1/events", None)


def test_approval_page_text_and_challenge_come_from_apid(system, paths):
    _, auth, device, _, _ = system
    from tests.api.test_plugin_authorization import PLUGIN
    result = auth.ceremonies.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    service = UiService(auth)
    options = service.call("approval.options", {"id": result["approval_id"]})
    assert "Plugin: dashboard" in options["plan"]
    assert "Action: project.pause\nProject: myapp" in options["plan"]
    assert "public_key" not in json.dumps(options)
    service.call("approval.complete", {"id": result["approval_id"], "address": "192.0.2.1", "response": device.response(
        decode(options["publicKey"]["challenge"]), counter=2)})
    audit = [json.loads(line) for line in paths.audit_log.read_text().splitlines()]
    assert any(r["action"] == "ui.high_risk_approved" and r["params"]["plan"] == options["plan"] for r in audit)


def test_unknown_destination_or_fields_cannot_start_login(system):
    _, auth, _, _, _ = system
    service = UiService(auth)
    with pytest.raises(VerificationError):
        service.call("login.start", {"host": "evil.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1"})
    with pytest.raises(Exception):
        service.call("login.start", {"host": "ui.example.com", "redirect": "https://evil.example.com"})


def test_login_binding_survives_start_completion_and_exchange(system):
    _, auth, device, _, _ = system
    service = UiService(auth)
    binding = "a" * 64
    options = service.call("login.start", {"host": "ui.example.com", "nonce_hash": binding, "address": "192.0.2.1"})
    response = device.response(decode(options["publicKey"]["challenge"]), rp=RP, counter=2)
    params = {"host": "ui.example.com", "nonce_hash": "b" * 64, "id": options["id"], "response": response, "address": "192.0.2.1"}
    with pytest.raises(VerificationError):
        service.call("login.complete", params)
    code = service.call("login.complete", {**params, "nonce_hash": binding})["code"]
    with pytest.raises(VerificationError):
        service.call("session.exchange", {"host": "ui.example.com", "code": code, "nonce_hash": "b" * 64})
    assert service.call("session.exchange", {"host": "ui.example.com", "code": code, "nonce_hash": binding})["session"]


def test_gate_login_address_is_required_but_not_persisted(system):
    _, auth, _, _, _ = system
    service = UiService(auth)
    params = {"host": "ui.example.com", "nonce_hash": "0" * 64}
    with pytest.raises(ActionError, match="fields"):
        service.call("login.start", params)
    options = service.call("login.start", {**params, "address": "2001:db8::/64"})
    assert "address" not in auth.ceremonies.pending(options["id"], "login")["payload"]
    assert not any(record["purpose"] == "login" for record in auth.ceremonies._read().values())


def test_login_audit_does_not_record_the_stateless_token(system, paths):
    _, auth, device, _, _ = system
    service = UiService(auth)
    options = service.call("login.start", {"host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1"})
    response = device.response(decode(options["publicKey"]["challenge"]), rp=RP, counter=2)
    service.call("login.complete", {"id": options["id"], "host": "ui.example.com", "nonce_hash": "0" * 64,
                                   "response": response, "address": "192.0.2.1"})
    assert options["id"] not in paths.audit_log.read_text()
