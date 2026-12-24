# SPDX-License-Identifier: Apache-2.0
"""Security reads require explicit permission; session changes require approval."""
import json
import os

import pytest
import yaml

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.security_views import log_page
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import digest, make_proof
from boxmunge.api.webauthn import encode, decode
from boxmunge.plugin_root_flags import RootFlags
from tests.api.test_plugin_authorization import KEY, PLUGIN, system as system_fixture

system = system_fixture


def registration_permission(paths, doc, enabled):
    doc["plugins"]["dashboard"]["security_view"] = enabled
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))


def permission(paths, doc, enabled):
    registration_permission(paths, doc, enabled)
    RootFlags.set_security(paths, 'dashboard', enabled)


def security_read(system, app, path):
    _, auth, device, *_ = system
    request = auth.ceremonies.request_approval(PLUGIN, 'security.summary', {'view': path.split('?')[0].rsplit('/', 1)[1]})
    pending = auth.ceremonies.pending(request['approval_id'], 'approve')
    device.test_counter = getattr(device, 'test_counter', 1) + 1
    auth.ceremonies.complete(pending['id'], 'approve', device.response(
        decode(pending['challenge']), counter=device.test_counter))
    target = path + ('&' if '?' in path else '?') + 'approval_id=' + pending['id']
    return app.handle('GET', target, None)


@pytest.mark.parametrize("name", ["sessions", "passkeys", "signins", "audit"])
def test_security_views_need_explicit_permission(system, name):
    invoker, _, _, _, _ = system
    app = ApiApp(invoker, PLUGIN, mode="installed")
    assert app.handle("GET", "/v1/security/" + name, None)[0] == 403


def test_current_session_is_own_host_bound_single_use_and_needs_no_permission(system):
    invoker, _, _, session, _ = system
    app = ApiApp(invoker, PLUGIN, mode="installed")
    proof = make_proof(KEY, session, "dashboard")
    body = json.dumps({"session_proof": proof}).encode()
    status, result = app.handle("POST", "/v1/session", body)
    assert status == 200
    record = result["data"]
    assert set(record) == {"id", "host", "created", "last_used", "expires"}
    assert record["id"] == digest(session) and record["host"] == "ui.example.com"
    assert record["created"] < record["expires"]
    assert app.handle("POST", "/v1/session", body)[0] == 401
    assert app.handle("POST", "/v1/session", b'{}')[0] == 401


def test_security_records_exclude_key_material_and_pages_reflect_revocation(system, paths):
    invoker, _, _, _, doc = system
    permission(paths, doc, True)
    app = ApiApp(invoker, PLUGIN, mode="installed")
    status, result = security_read(system, app, "/v1/security/passkeys")
    assert status == 200
    assert set(result["data"]["passkeys"][0]) == {"credential_id", "label", "created", "last_used"}
    assert security_read(system, app, "/v1/security/sessions")[1]["data"]["sessions"][0]["expires"]
    status, page = security_read(system, app, "/v1/security/audit?limit=1")
    assert status == 200 and len(page["data"]["entries"]) == 1 and page["data"]["next_cursor"]
    permission(paths, doc, False)
    assert app.handle("GET", "/v1/security/audit?cursor=" + page["data"]["next_cursor"], None)[0] == 403
    assert app.handle("POST", "/v1/security/passkeys", b'{}')[0] == 403


def test_log_pages_pin_inode_and_keep_incomplete_line_for_catchup(tmp_path):
    file = tmp_path / "audit.jsonl"
    file.write_text('{"action":"other"}\n{"action":"ui.login_complete","outcome":"succeeded","ts":"now","params":{"host":"ui.example.com"}}\n{"unfinished":')
    first = log_page(file, limit=1, signins=True)
    assert first["entries"] == [] and first["next_cursor"]
    second = log_page(file, first["cursor"], limit=1, signins=True)
    assert second["entries"] == [{"ts": "now", "host": "ui.example.com", "outcome": "succeeded"}]
    unfinished = log_page(file, second["cursor"])
    assert unfinished["entries"] == [] and unfinished["cursor"] == second["cursor"]
    with file.open("a") as stream:
        stream.write('true}\n')
    assert log_page(file, second["cursor"])["entries"] == [{"unfinished": True}]
    file.rename(tmp_path / "old.log")
    file.write_text('{}\n')
    with pytest.raises(ActionError, match="rotated"):
        log_page(file, second["cursor"])


@pytest.mark.parametrize("kind", ["symlink", "fifo"])
def test_log_view_refuses_replaced_nonregular_files(tmp_path, kind):
    path = tmp_path / "audit.jsonl"
    if kind == "symlink":
        target = tmp_path / "other"
        target.write_text('{}\n')
        path.symlink_to(target)
    else:
        os.mkfifo(path)
    with pytest.raises(OSError):
        log_page(path)


@pytest.mark.parametrize("security_view", [False, True])
def test_session_end_needs_separate_root_enablement_even_with_wildcard_consent(system, paths, security_view):
    from tests.api.test_plugin_authorization import consent
    invoker, auth, _, session, doc = system
    consent(paths, {"*": {"dashboard": "operate"}})
    registration_permission(paths, doc, security_view)
    params = {"id": digest(session)}
    before = auth.ceremonies._read()
    with pytest.raises(ActionError) as caught:
        auth.ceremonies.request_approval(PLUGIN, "sessions.end", params)
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert "root" in caught.value.message.lower()
    with pytest.raises(ActionError) as caught:
        invoker.invoke("sessions.end", params, PLUGIN,
                       session_proof=make_proof(KEY, session, "dashboard"))
    assert caught.value.code is ErrorCode.FORBIDDEN
    assert auth.ceremonies._read() == before
    auth.sessions.active_id(digest(session))
    assert not list(paths.jobs_queue.glob("*.json"))


@pytest.mark.parametrize("value", [None, 1, "yes", [], {}])
def test_legacy_security_value_is_preserved_but_ignored_for_access(system, paths, value):
    _, auth, _, _, doc = system
    registration_permission(paths, doc, value)
    assert auth.grants.read()["dashboard"].security_view == value
    app = ApiApp(system[0], PLUGIN, mode="installed")
    assert app.handle("GET", "/v1/security/sessions", None)[0] == 403


@pytest.mark.parametrize("offset", [1, 4, 12])
def test_handmade_midline_log_cursor_is_invalid_params(tmp_path, offset):
    from boxmunge.api.admission import canonical
    path = tmp_path / "audit.jsonl"
    path.write_text('{"action":"other"}\n{"action":"next"}\n')
    st = path.stat()
    cursor = encode(canonical([st.st_dev, st.st_ino, offset]).encode())
    with pytest.raises(ActionError) as error:
        log_page(path, cursor)
    assert error.value.code is ErrorCode.INVALID_PARAMS
    assert "cursor" in str(error.value).lower()


def test_handmade_complete_record_cursor_remains_usable(tmp_path):
    from boxmunge.api.admission import canonical
    path = tmp_path / "audit.jsonl"
    first = b'{"action":"first"}\n'
    path.write_bytes(first + b'{"action":"next"}\n')
    st = path.stat()
    cursor = encode(canonical([st.st_dev, st.st_ino, len(first)]).encode())
    assert log_page(path, cursor)["entries"] == [{"action": "next"}]



def test_security_permission_exposes_box_wide_records_with_named_project_grant(system, paths):
    invoker, _, _, _, doc = system
    entry = doc["plugins"]["dashboard"]
    entry.update(grant={"myapp": "observe"}, security_view=True)
    entry.pop("all", None)
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    with paths.audit_log.open("a") as stream:
        stream.write('{"action":"project.read","project":"outside-grant"}\n')
    RootFlags.set_security(paths, "dashboard", True)
    app = ApiApp(invoker, PLUGIN, mode="installed")
    status, result = security_read(system, app, "/v1/security/audit")
    assert status == 200
    assert any(record.get("project") == "outside-grant" for record in result["data"]["entries"])


@pytest.mark.parametrize("scope", ["all-operate", "named-operate", "all-observe", "observe-override"])
def test_legacy_session_scope_cannot_replace_root_enablement(system, paths, monkeypatch, scope):
    invoker, auth, _, session, doc = system
    entry = doc["plugins"]["dashboard"]
    entry["grant"] = {"myapp": "operate"} if scope == "named-operate" else {"myapp": "observe"} if scope == "observe-override" else {}
    entry.pop("all", None)
    if scope != "named-operate":
        entry["all"] = "observe" if scope == "all-observe" else "operate"
    registration_permission(paths, doc, True)
    params = {"id": digest(session)}
    app = ApiApp(invoker, PLUGIN, mode="installed")
    assert app.handle("GET", "/v1/security/sessions", None)[0] == 403
    assert "sessions.end" not in {action["name"] for action in invoker.catalog(PLUGIN)}
    monkeypatch.setattr(auth.sessions, "consume", lambda *a, **kw: pytest.fail("refused session change consumed proof"))
    body = json.dumps({"action": "sessions.end", "params": params,
                       "session_proof": make_proof(KEY, session, "dashboard")}).encode()
    status, result = app.handle("POST", "/v1/approvals", body)
    assert status == 403 and "root" in result["error"]["message"].lower()
    action = invoker._registry.get("sessions.end")
    with pytest.raises(ActionError) as caught:
        auth.check(action, params, PLUGIN, None, None)
    assert caught.value.code is ErrorCode.FORBIDDEN


def test_security_response_rechecks_root_flag_after_read(system, paths, monkeypatch):
    invoker, _, _, _, doc = system
    permission(paths, doc, True)
    def page(*args, **kwargs):
        RootFlags.set_security(paths, 'dashboard', False)
        return {'entries': [], 'cursor': None, 'next_cursor': None}
    monkeypatch.setattr('boxmunge.api.security_views.log_page', page)
    app = ApiApp(invoker, PLUGIN, mode='installed')
    status, _ = security_read(system, app, '/v1/security/audit')
    assert status == 403


@pytest.mark.parametrize('wrong', ['sessions', 'passkeys', 'signins', 'missing'])
def test_security_route_approval_is_bound_to_view_and_unknown_path_keeps_it(system, paths, wrong):
    invoker, auth, device, _, doc = system
    permission(paths, doc, True)
    app = ApiApp(invoker, PLUGIN, mode='installed')
    requested = auth.ceremonies.request_approval(PLUGIN, 'security.summary', {'view': 'audit'})
    pending = auth.ceremonies.pending(requested['approval_id'], 'approve')
    from boxmunge.api.plan_text import describe
    assert 'audit' in describe('security.summary', pending['payload']['params'], pending['payload']['plan'])
    auth.ceremonies.complete(pending['id'], 'approve', device.response(decode(pending['challenge']), counter=2))
    approval = '?approval_id=' + pending['id']
    assert app.handle('GET', '/v1/security/' + wrong + approval, None)[0] == (404 if wrong == 'missing' else 401)
    assert app.handle('GET', '/v1/security/audit' + approval, None)[0] == 200


@pytest.mark.parametrize("name", ["sessions", "passkeys", "signins", "audit"])
def test_security_views_are_not_open_to_a_project_key(system, name):
    from boxmunge.api.principal import Principal
    from tests.access_helpers import AGENT, AGENT_KEY, parse_document, make_document
    grants = [g for g in parse_document(make_document()).grants if g.principal == AGENT]
    key = Principal.project_agent(AGENT, "ssh", AGENT_KEY, grants)
    app = ApiApp(system[0], key, mode="installed")
    assert app.handle("GET", "/v1/security/" + name, None)[0] == 403
