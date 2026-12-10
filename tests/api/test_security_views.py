# SPDX-License-Identifier: Apache-2.0
"""Security reads require explicit permission; session changes require approval."""
import json
import os
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.api import job_writer
from boxmunge.api.app_worker import AppWorkerService
from boxmunge.api.authorization import verify_worker
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.security_views import log_page
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import digest, make_proof
from boxmunge.api.webauthn import VerificationError, decode, encode
from boxmunge.api.worker_identity import WorkerIdentity
from boxmunge.app_bridge import AppRelay
from boxmunge.state import StateError
from tests.api.test_plugin_authorization import KEY, PLUGIN, system as system_fixture
from tests.test_app_bridge import _stat

system = system_fixture


def permission(paths, doc, enabled):
    doc["plugins"]["dashboard"]["security_view"] = enabled
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))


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
    status, result = app.handle("GET", "/v1/security/passkeys", None)
    assert status == 200
    assert set(result["data"]["passkeys"][0]) == {"credential_id", "label", "created", "last_used"}
    assert app.handle("GET", "/v1/security/sessions", None)[1]["data"]["sessions"][0]["expires"]
    status, page = app.handle("GET", "/v1/security/audit?limit=1", None)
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


@pytest.mark.parametrize("revoke", [False, "security_view", "named_operate", "observe_all", "observe_override"])
def test_session_end_needs_signed_approval_current_permission_and_worker_identity(system, paths, tmp_path, revoke):
    invoker, auth, device, session, doc = system
    params = {"id": digest(session)}
    with pytest.raises(ActionError, match="security_view"):
        auth.ceremonies.request_approval(PLUGIN, "sessions.end", params)
    doc["plugins"]["dashboard"].update(grant={}, all="operate")
    permission(paths, doc, True)
    request = auth.ceremonies.request_approval(PLUGIN, "sessions.end", params)
    pending = auth.ceremonies.pending(request["approval_id"], "approve")
    auth.ceremonies.complete(pending["id"], "approve", device.response(decode(pending["challenge"]), counter=2))
    job = invoker.invoke("sessions.end", params, PLUGIN, {"approval_id": pending["id"]}).data
    assert job["project"] is None
    app = ApiApp(invoker, PLUGIN, mode="installed")
    assert app.handle("GET", "/v1/approvals/" + job["id"], None)[1]["data"]["status"] == "approved"
    assert app.handle("GET", "/v1/jobs/" + job["id"], None)[0] == 200
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
    (proc / str(os.getpid())).mkdir()
    (proc / str(os.getpid()) / "stat").write_text(_stat(777))
    job_writer.claim(paths, job["id"], WorkerIdentity("boot-1", os.getpid(), 777), datetime.now(timezone.utc))
    def verify(p, record, plan, action):
        return verify_worker(p, record, plan, action, grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)
    relay = AppRelay(paths, 16 * 65536, keys=SimpleNamespace())
    service = AppWorkerService(invoker, relay, os.getuid(), proc=proc, verify=verify)
    with pytest.raises(ActionError):
        service.run(job["id"], (os.getpid()+1, os.getuid(), os.getgid()))
    if revoke:
        entry = doc["plugins"]["dashboard"]
        if revoke == "named_operate":
            entry.pop("all")
            entry["grant"] = {"myapp": "operate"}
        elif revoke == "observe_all":
            entry["all"] = "observe"
        elif revoke == "observe_override":
            entry["grant"] = {"myapp": "observe"}
        permission(paths, doc, revoke != "security_view")
        with pytest.raises(StateError, match="security_view" if revoke == "security_view" else "operate: all"):
            service.run(job["id"], (os.getpid(), os.getuid(), os.getgid()))
        auth.sessions.active_id(digest(session))
    else:
        assert service.run(job["id"], (os.getpid(), os.getuid(), os.getgid())) == {}
        with pytest.raises(VerificationError):
            auth.sessions.active_id(digest(session))
        with pytest.raises(ActionError, match="claimed"):
            service.run(job["id"], (os.getpid(), os.getuid(), os.getgid()))
        assert '"action":"sessions.end","job"' in paths.audit_log.read_text()


@pytest.mark.parametrize("value", [None, 1, "yes", [], {}])
def test_registration_refuses_non_boolean_security_permission(system, paths, value):
    from boxmunge.state import StateError
    _, auth, _, _, doc = system
    permission(paths, doc, value)
    with pytest.raises(StateError, match="security_view"):
        auth.grants.read()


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
    app = ApiApp(invoker, PLUGIN, mode="installed")
    status, result = app.handle("GET", "/v1/security/audit", None)
    assert status == 200
    assert any(record.get("project") == "outside-grant" for record in result["data"]["entries"])


@pytest.mark.parametrize("scope,allowed", [("all-operate", True), ("named-operate", False),
    ("all-observe", False), ("observe-override", False)])
def test_session_end_requires_all_project_operate_scope_before_approval(system, paths, monkeypatch, scope, allowed):
    invoker, auth, _, session, doc = system
    entry = doc["plugins"]["dashboard"]
    entry["grant"] = {"myapp": "operate"} if scope == "named-operate" else {"myapp": "observe"} if scope == "observe-override" else {}
    entry.pop("all", None)
    if scope != "named-operate":
        entry["all"] = "observe" if scope == "all-observe" else "operate"
    permission(paths, doc, True)
    params = {"id": digest(session)}
    app = ApiApp(invoker, PLUGIN, mode="installed")
    assert app.handle("GET", "/v1/security/sessions", None)[0] == 200
    catalog = {action["name"] for action in invoker.catalog(PLUGIN)}
    if allowed:
        assert "sessions.end" in catalog
        assert auth.ceremonies.request_approval(PLUGIN, "sessions.end", params)["approval_id"]
    else:
        assert "sessions.end" not in catalog
        with pytest.raises(ActionError) as error:
            auth.ceremonies.request_approval(PLUGIN, "sessions.end", params)
        assert error.value.code is ErrorCode.FORBIDDEN
        if scope == "named-operate":
            assert "operate: all" in error.value.message
        monkeypatch.setattr(auth.sessions, "consume", lambda *a, **kw: pytest.fail("refused scope consumed proof"))
        body = json.dumps({"action": "sessions.end", "params": params,
                           "session_proof": make_proof(KEY, session, "dashboard")}).encode()
        status, result = app.handle("POST", "/v1/approvals", body)
        assert status == 403
        if scope == "named-operate":
            assert "operate: all" in result["error"]["message"]
        action = invoker._registry.get("sessions.end")
        with pytest.raises(ActionError) as checked:
            auth.check(action, params, PLUGIN, None, None)
        assert checked.value.code is ErrorCode.FORBIDDEN
        with pytest.raises(ActionError) as invoked:
            invoker.invoke("sessions.end", params, PLUGIN)
        assert invoked.value.code is ErrorCode.FORBIDDEN
