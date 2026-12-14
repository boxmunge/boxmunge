# SPDX-License-Identifier: Apache-2.0
"""Independent budgets preserve login, project operations and other plugins."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from boxmunge.api import login_alerts
from boxmunge.api.principal import Principal
from boxmunge.api.refusal_budget import RefusalBudget
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import make_proof
from boxmunge.api.ui_api import UiService
from boxmunge.api.webauthn import VerificationError, decode
from boxmunge.fileutil import project_lock
from tests.api import test_plugin_authorization as shared

system = shared.system


def test_session_checks_and_failed_exchanges_do_not_write_records(system, paths):
    _, auth, _, session, _ = system
    service = UiService(auth)
    before = paths.audit_log.read_bytes()
    service.call("session.check", {"session": session, "host": "ui.example.com"})
    with pytest.raises(VerificationError):
        service.call("session.exchange", {"code": "missing", "host": "ui.example.com", "nonce_hash": "0" * 64})
    assert paths.audit_log.read_bytes() == before
    code = auth.sessions.issue_code("credential", "ui.example.com", "0" * 64)
    service.call("session.exchange", {"code": code, "host": "ui.example.com", "nonce_hash": "0" * 64})
    added = paths.audit_log.read_bytes()[len(before):].splitlines()
    assert len(added) == 1 and json.loads(added[0])["outcome"] == "succeeded"


def test_approval_quota_precedes_project_lock_and_preserves_other_purposes(system, monkeypatch):
    _, auth, _, _, _ = system
    for _ in range(4):
        auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})
    @contextmanager
    def forbidden(*args):
        pytest.fail("full plugin quota must be checked before project locking")
        yield
    monkeypatch.setattr("boxmunge.api.ceremonies.resolution_lock", forbidden)
    with pytest.raises(VerificationError, match="Four approvals"):
        auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})
    auth.ceremonies.login("ui.example.com", nonce_hash="0" * 64)
    auth.ceremonies.enrollment(Principal.operator(), "spare")


def test_approval_reservation_is_removed_when_resolution_fails(system, monkeypatch):
    _, auth, _, _, _ = system
    @contextmanager
    def unavailable(*args):
        raise RuntimeError("project unavailable")
        yield
    monkeypatch.setattr("boxmunge.api.ceremonies.resolution_lock", unavailable)
    for _ in range(6):
        with pytest.raises(RuntimeError):
            auth.ceremonies.request_approval(shared.PLUGIN, "project.pause", {"project": "myapp"})
    assert not any(r["purpose"] == "approve" for r in auth.ceremonies._read().values())


def test_approval_endpoint_requires_fresh_live_session_proof(system):
    invoker, auth, _, session, _ = system
    app = ApiApp(invoker, shared.PLUGIN, mode="installed")
    body = {"action": "project.pause", "params": {"project": "myapp"}}
    assert app.handle("POST", "/v1/approvals", json.dumps(body).encode())[0] == 401
    body["session_proof"] = make_proof(auth.sessions.key, session, shared.PLUGIN.name)
    assert app.handle("POST", "/v1/approvals", json.dumps(body).encode())[0] == 200
    assert app.handle("POST", "/v1/approvals", json.dumps(body).encode())[0] == 401


def test_passkey_failure_alerts_are_globally_throttled_and_persistent(system, paths, monkeypatch):
    notices = []
    monkeypatch.setattr("boxmunge.notify.notify", lambda *args, **kwargs: notices.append(args))
    for _ in range(5):
        login_alerts.failed(paths, "192.0.2.1", clock=lambda: 10000)
    for _ in range(9):
        login_alerts.failed(paths, "198.51.100.1", clock=lambda: 10001)
    assert len(notices) == 1
    login_alerts.failed(paths, "192.0.2.1", clock=lambda: 13600)
    assert len(notices) == 2
    assert "10 passkey" in notices[1][2] and "2 distinct" in notices[1][2]


def test_only_live_passkey_verification_failures_count(system, monkeypatch):
    _, auth, device, _, _ = system
    failures = []
    monkeypatch.setattr(login_alerts, "failed", lambda *args: failures.append(args))
    service = UiService(auth)
    with pytest.raises(VerificationError):
        service.call("login.complete", {"id": "missing", "host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1", "response": {}})
    assert not failures
    login = auth.ceremonies.login("ui.example.com", nonce_hash="0" * 64)
    response = device.response(decode(login["publicKey"]["challenge"]), counter=2)
    response["signature"] = "AA"
    params = {"id": login["id"], "host": "ui.example.com", "nonce_hash": "0" * 64, "address": "192.0.2.1", "response": response}
    with pytest.raises(VerificationError):
        service.call("login.complete", params)
    assert len(failures) == 1
    with pytest.raises(VerificationError):
        service.call("login.complete", params)
    # Failed assertions do not consume stateless challenges. A retry is a
    # new verification attempt and still contributes to failure alerts.
    assert len(failures) == 2


def test_refusals_have_independent_budgets_and_periodic_totals():
    records, now = [], [1000]
    budget = RefusalBudget(records.append, clock=lambda: now[0])
    try:
        for _ in range(30):
            budget.record("plugin:first", {"principal": "plugin:first"})
        budget.record("plugin:second", {"principal": "plugin:second"})
        assert len(records) == 11
        now[0] += 60
        budget.flush()
        assert records[-1]["message"] == "20 refusals suppressed"
    finally:
        if budget.timer:
            budget.timer.cancel()


def test_app_reads_are_bounded_without_holding_the_project_lock(system, paths):
    invoker, _, _, _, _ = system
    entered = threading.Barrier(3)
    release = threading.Event()
    class Relay:
        def catalog(self, project):
            entered.wait(timeout=3)
            assert release.wait(3)
            return {"project": project, "data": [], "actions": []}
    invoker._app_relay = Relay()
    with ThreadPoolExecutor(max_workers=2) as pool:
        reads = [pool.submit(invoker.invoke, "app.catalog", {"project": "myapp"}, shared.PLUGIN) for _ in range(2)]
        try:
            entered.wait(timeout=3)
            with project_lock("myapp", paths):
                with pytest.raises(ActionError) as exc:
                    invoker.invoke("app.catalog", {"project": "myapp"}, shared.PLUGIN)
                assert exc.value.code is ErrorCode.BUSY
        finally:
            release.set()
        for read in reads:
            assert read.result().data["project"] == "myapp"
