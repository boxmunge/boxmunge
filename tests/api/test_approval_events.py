# SPDX-License-Identifier: Apache-2.0
"""Approval changes share the fleet stream and have a scoped reconnect read."""

import pytest
import yaml

from boxmunge.api.frontend import Frontend
from boxmunge.api.principal import Principal
from boxmunge.api.server import ApiApp
from boxmunge.api.webauthn import decode
from tests.api import test_plugin_authorization as shared
from tests.api.test_sse import messages, next_message, open_stream
from tests.api.unix_http import serving

system = shared.system


def test_current_plugin_get_and_live_sse_share_approval_changes(system, sock_path):
    invoker, auth, device, _, _ = system
    app = ApiApp(invoker, shared.PLUGIN, mode="installed")
    approval = auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})
    identifier = approval["approval_id"]
    stream = app.event_stream("/v1/events", None)
    initial = messages(b"".join(stream.initial))
    assert [event["event"] for event in initial] == ["snapshot", "approval"]
    assert initial[-1]["data"]["data"]["status"] == "pending"
    pending = auth.ceremonies.pending(identifier, "approve")
    auth.ceremonies.complete(identifier, "approve", device.response(decode(pending["challenge"]), counter=2))
    change = messages(b"".join(stream._approval_events()))
    assert [event["event"] for event in change] == ["approval"]
    assert change[0]["data"]["data"] == {"approval_id": identifier, "status": "approved", "expires": pending["expires"]}
    assert messages(b"".join(stream._approval_events())) == []
    status, body = app.handle("GET", "/v1/approvals", None)
    assert status == 200 and body["data"]["approvals"] == [change[0]["data"]["data"]]
    assert app.handle("GET", "/v1/approvals/" + identifier, None)[1]["data"] == body["data"]["approvals"][0]
    with serving(app, sock_path):
        conn, response = open_stream(sock_path, "/v1/events")
        try:
            assert next_message(response)["event"] == "snapshot"
            assert next_message(response)["data"]["data"]["status"] == "approved"
        finally:
            conn.close()


def test_approval_reads_are_own_principal_and_current_scope_only(system, paths):
    invoker, auth, _, _, doc = system
    identifier = auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})["approval_id"]
    doc["plugins"]["other"] = {**doc["plugins"]["dashboard"], "host": "other.example.com", "uid": 62001}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    other = ApiApp(invoker, Principal.plugin("other"), mode="installed")
    assert other.handle("GET", "/v1/approvals", None)[1]["data"] == {"approvals": []}
    assert other.handle("GET", "/v1/approvals/" + identifier, None)[0] == 404
    app = ApiApp(invoker, shared.PLUGIN, mode="installed")
    stream = app.event_stream("/v1/events", None)
    doc["plugins"]["dashboard"]["grant"] = {"myapp": "observe"}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    stream._poll()
    assert app.handle("GET", "/v1/approvals", None)[1]["data"] == {"approvals": []}


def test_failed_and_expired_approval_states_are_visible(system):
    invoker, auth, _, _, _ = system
    identifier = auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})["approval_id"]
    app = ApiApp(invoker, shared.PLUGIN, mode="installed")
    stream = app.event_stream("/v1/events", None)
    with pytest.raises(ValueError):
        auth.ceremonies.complete(identifier, "approve", {})
    assert messages(b"".join(stream._approval_events()))[-1]["data"]["data"]["status"] == "failed"
    auth.ceremonies.clock = lambda: 10**12
    assert messages(b"".join(stream._approval_events()))[-1]["data"]["data"]["status"] == "expired"


def test_unprivileged_transport_delivers_the_same_scoped_approval_event(system):
    invoker, auth, _, _, _ = system
    root = ApiApp(invoker, shared.PLUGIN, mode="installed")
    class Client:
        def stream(self, target, last_ids):
            return root.event_stream(target, last_ids)
        def request(self, *args):
            pytest.fail("an event subscription must not poll approval GETs")
    stream = Frontend(Client()).event_stream("/v1/events", None)
    identifier = auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})["approval_id"]
    event = messages(b"".join(stream._approval_events()))[-1]
    assert event["event"] == "approval" and event["data"]["data"]["approval_id"] == identifier


def test_approval_identifier_is_validated_before_private_state_reads(system, monkeypatch):
    app = ApiApp(system[0], shared.PLUGIN, mode="installed")
    monkeypatch.setattr(system[1].ceremonies, "states", lambda *a, **k: pytest.fail("invalid id reached state"))
    assert app.handle("GET", "/v1/approvals/invalid", None)[0] == 401


def test_reserved_approval_cannot_complete_before_its_plan_is_ready(system):
    _, auth, _, _, _ = system
    record = auth.ceremonies._issue("approve", {"principal": shared.PLUGIN.id,
        "action": "project.pause", "params": {"project": "myapp"}, "plan": None}, 120)
    with pytest.raises(ValueError, match="still being prepared"):
        auth.ceremonies.complete(record["id"], "approve", {})
    assert not auth.ceremonies.pending(record["id"], "approve")["used"]


def test_unexpected_approval_errors_use_the_fixed_api_message(system, monkeypatch):
    import json
    from boxmunge.api.sessions import make_proof
    invoker, auth, _, session, _ = system
    def failed(*args, **kwargs):
        raise KeyError("private operational detail")
    monkeypatch.setattr(auth.ceremonies, "request_approval", failed)
    doc = {"action": "project.pause", "params": {"project": "myapp"},
           "session_proof": make_proof(auth.sessions.key, session, shared.PLUGIN.name)}
    status, body = ApiApp(invoker, shared.PLUGIN, mode="installed").handle("POST", "/v1/approvals", json.dumps(doc).encode())
    assert status == 500
    assert "private operational detail" not in json.dumps(body)


def test_approval_admission_refuses_internal_project_names(system, paths):
    from boxmunge.api.webauthn import VerificationError
    # Reach name validation through an authorized scope; a plugin without that
    # scope is refused before the name can reveal anything about the project.
    doc = system[4]
    doc["plugins"]["dashboard"]["all"] = "operate"
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    with pytest.raises(VerificationError, match="reserved"):
        system[1].ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "boxmunge-selftest"})


@pytest.mark.parametrize("refusal", ["action", "params", "capacity"])
def test_refused_approval_keeps_its_session_proof(system, refusal):
    import json
    from boxmunge.api.sessions import make_proof
    invoker, auth, _, session, _ = system
    proof = make_proof(auth.sessions.key, session, shared.PLUGIN.name)
    doc = {"action": "project.pause", "params": {"project": "myapp"}, "session_proof": proof}
    if refusal == "capacity":
        for _ in range(4):
            auth.ceremonies.request_approval(shared.PLUGIN, doc["action"], doc["params"])
    elif refusal == "params":
        doc["params"]["unexpected"] = True
    else:
        doc["action"] = "missing.action"
    status, _ = ApiApp(invoker, shared.PLUGIN, mode="installed").handle(
        "POST", "/v1/approvals", json.dumps(doc).encode())
    assert status >= 400
    # Refusal before reservation must leave the same proof usable.
    assert auth.sessions.consume(proof, shared.PLUGIN.name, host="ui.example.com")


def test_approval_with_invalid_proof_creates_no_ceremony(system):
    import json
    invoker, auth, _, _, _ = system
    before = auth.ceremonies._read()
    doc = {"action": "project.pause", "params": {"project": "myapp"}, "session_proof": "invalid"}
    status, _ = ApiApp(invoker, shared.PLUGIN, mode="installed").handle(
        "POST", "/v1/approvals", json.dumps(doc).encode())
    assert status == 401
    assert auth.ceremonies._read() == before
