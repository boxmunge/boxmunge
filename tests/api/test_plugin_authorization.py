# SPDX-License-Identifier: Apache-2.0
import fcntl
import os
from dataclasses import replace
from datetime import datetime, timezone

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from boxmunge.api.actions import build_registry
from boxmunge.api.admission import read, reuse_or_write
from boxmunge.api.audit import AuditLog
from boxmunge.api.authorization import PluginAuthorization, verify_worker
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.invoke import Invoker
from boxmunge.api.job_writer import new_record
from boxmunge.api.jobs import JobStore
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk, app_risk
from boxmunge.api.sessions import Sessions, make_proof
from boxmunge.api.webauthn import decode
from boxmunge.state import StateError
from boxmunge.lock_file import LockFile
from tests.api.fakes import StubHost
from tests.api.software_authenticator import Authenticator

RP = "auth.box.example.com"
PLUGIN = Principal.plugin("dashboard")
KEY = b"s" * 32


def consent(paths, entries):
    """Make exactly these consent tiers the root-held ones, as the fixture's root user."""
    from boxmunge.plugin_access import BoxConsent
    held = BoxConsent.create_empty(paths).entries
    for project, plugins in held.items():
        for plugin in plugins:
            BoxConsent.remove(paths, project, plugin)
    for project, plugins in entries.items():
        for plugin, tier in plugins.items():
            BoxConsent.add(paths, project, plugin, tier, "test operator")


@pytest.fixture
def system(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    paths.audit_log.touch()
    consent(paths, {"myapp": {"dashboard": "manage"}})
    (paths.state / "projects.txt").write_text("myapp\n")
    paths.project_dir("myapp").mkdir(parents=True)
    paths.jobs_queue.mkdir(parents=True)
    doc = {"version": 1, "plugins": {"dashboard": {'revision': 'r1', 'host': 'ui.example.com', 'uid': 62000, 'grant': {'myapp': 'operate'}}}}
    path = paths.config / "plugins.yml"
    path.write_text(yaml.safe_dump(doc))
    path.chmod(0o600)
    grants = PluginGrants(paths, owner=os.getuid())
    registry = build_registry()
    ceremonies = Ceremonies(paths, RP, registry, authorize_resource=grants.authorize)
    device = Authenticator(-7)
    monkeypatch.setattr("boxmunge.notify.notify", lambda *a, **k: True)
    enrollment = ceremonies.enrollment(Principal.operator(), "phone")
    ceremonies.complete(enrollment["id"], "enroll", device.response(
        decode(enrollment["publicKey"]["challenge"]), registering=True),
        token=enrollment["token"])
    key = Ed25519PrivateKey.generate()
    sessions = Sessions(paths, KEY, credential_active=lambda _: True)
    code = sessions.issue_code("credential", "ui.example.com", "0" * 64)
    session = sessions.exchange(code, "ui.example.com", "0" * 64)
    auth = PluginAuthorization(paths, grants, ceremonies, sessions, key)
    invoker = Invoker(registry, paths, StubHost(), AuditLog(paths.audit_log, create=False),
                      jobs=True, authorization=auth)
    return invoker, auth, device, session, doc


def approved(auth, device):
    request = auth.ceremonies.request_approval(PLUGIN, "project.pause", {"project": "myapp"})
    pending = auth.ceremonies.pending(request["approval_id"], "approve")
    auth.ceremonies.complete(pending["id"], "approve", device.response(decode(pending["challenge"]), counter=2))
    return {"approval_id": pending["id"]}


def test_registry_is_the_only_source_of_risk():
    registry = build_registry()
    for name in ("restore", "rollback", "deploy", "promote", "pause"):
        assert registry.get("project." + name).risk is Risk.HIGH
    for name in ("resume", "backup", "stage", "unstage"):
        assert registry.get("project." + name).risk is Risk.LOW
    assert app_risk({}) is Risk.HIGH
    assert app_risk({"risk": "unknown"}) is Risk.HIGH
    assert app_risk({"risk": "low"}) is Risk.LOW


def test_plugin_cannot_supply_low_risk_for_high_action(system):
    invoker, _, _, session, _ = system
    with pytest.raises(ActionError) as exc:
        invoker.invoke("project.pause", {"project": "myapp", "risk": "low"}, PLUGIN,
                       session_proof=make_proof(KEY, session, "dashboard"))
    assert exc.value.code is ErrorCode.INVALID_PARAMS
    with pytest.raises(ActionError) as exc:
        invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN,
                       session_proof=make_proof(KEY, session, "dashboard"))
    assert exc.value.code is ErrorCode.APPROVAL_REQUIRED


def test_low_risk_requires_live_proof_and_audits_session(system, paths):
    invoker, auth, _, session, _ = system
    with pytest.raises(ActionError):
        invoker.invoke("project.backup", {"project": "myapp"}, PLUGIN)
    job = invoker.invoke("project.backup", {"project": "myapp"}, PLUGIN,
                         session_proof=make_proof(KEY, session, "dashboard")).data
    sidecar = read(paths, job)
    principal, plan, evidence = verify_worker(paths, job, sidecar["plan"], invoker._registry.get("project.backup"),
        grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)
    assert principal == PLUGIN and "state" in plan
    assert evidence["session"] in paths.audit_log.read_text()
    auth.sessions.revoke(session)
    with pytest.raises(StateError, match="session ended"):
        verify_worker(paths, job, sidecar["plan"], invoker._registry.get("project.backup"),
            grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)


def test_high_risk_job_is_same_id_and_retry_never_republishes(system, paths):
    invoker, auth, device, _, _ = system
    approval = approved(auth, device)
    with LockFile(paths.project_lock_file("myapp")) as lock:
        assert lock.acquire(fcntl.LOCK_EX)
        with pytest.raises(ActionError) as caught:
            invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approval)
        assert caught.value.code is ErrorCode.BUSY
        assert not (paths.jobs_dir / (approval["approval_id"] + ".admission.json")).exists()
    first = invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approval).data
    assert first["id"] == approval["approval_id"]
    assert invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approval).data == first
    assert len(list(paths.jobs_queue.glob("*.json"))) == 1
    # Retrying an already published job does not require another assertion.
    with pytest.raises(ActionError):
        invoker.invoke("project.backup", {"project": "myapp"}, PLUGIN, approval)


def test_signed_evidence_refuses_tamper_and_revoked_grant(system, paths):
    invoker, auth, device, _, doc = system
    job = invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approved(auth, device)).data
    plan = read(paths, job)["plan"]
    def verify():
        return verify_worker(paths, job, plan, invoker._registry.get("project.pause"),
            grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)
    verify()
    plan["authorization"]["risk"] = "low"
    with pytest.raises(StateError, match="invalid or revoked"):
        verify()
    plan["authorization"]["risk"] = "high"
    doc["plugins"]["dashboard"]["revision"] = "r2"
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    with pytest.raises(StateError, match="grant changed"):
        verify()


def test_identical_orphan_can_be_reused_but_never_changed(paths):
    record = new_record("01J" + "A" * 23, "project.pause", {"project": "myapp"}, PLUGIN.id,
                        "myapp", datetime.now(timezone.utc))
    first = reuse_or_write(paths, record, {"state": "a"})
    assert reuse_or_write(paths, record, {"state": "a"}) == first
    with pytest.raises(StateError, match="different plan"):
        reuse_or_write(paths, record, {"state": "b"})


def test_real_worker_rebuilds_plugin_and_runs_once(system, paths, monkeypatch, tmp_path):
    from tests.api.test_job_worker import _stat
    from boxmunge.api.job_worker import run_job, NO_RUNNABLE_JOB
    invoker, auth, _, session, _ = system
    calls = []
    action = invoker._registry.get("project.backup")
    def handler(params, ctx):
        calls.append(ctx.principal)
        return {"snapshot": "fixture.age"}
    invoker._registry._actions[action.name] = replace(action, handler=handler)
    job = invoker.invoke(action.name, {"project": "myapp"}, PLUGIN,
                         session_proof=make_proof(KEY, session, "dashboard")).data
    def verify(p, record, plan, action):
        return verify_worker(p, record, plan, action, grants=auth.grants,
                             public_key=auth.key.public_key(), sessions=auth.sessions)
    monkeypatch.setattr("boxmunge.api.ui_keys.worker_verifier", verify)
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
    (proc / str(os.getpid())).mkdir()
    (proc / str(os.getpid()) / "stat").write_text(_stat(777))
    assert run_job(paths, job["id"], invoker._registry, StubHost(), proc=proc) == 0
    assert calls == [PLUGIN]
    store = JobStore(paths, result_schemas=invoker._result_schema_of)
    assert store.get(job["id"])["state"] == "succeeded"
    assert run_job(paths, job["id"], invoker._registry, StubHost(), proc=proc) == NO_RUNNABLE_JOB
    assert calls == [PLUGIN]


@pytest.mark.parametrize("tier", ["govern", "platform"])
def test_legacy_registration_grants_cannot_enable_privileged_tiers(system, paths, tier):
    invoker, auth, _, _, doc = system
    doc["plugins"]["dashboard"]["grant"] = {"myapp": tier}
    (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
    assert auth.grants.get("dashboard").principal == PLUGIN
    with pytest.raises(ActionError) as caught:
        invoker.invoke("supply_chain.trust_host", {"host": "example.com"}, PLUGIN)
    assert caught.value.code is ErrorCode.FORBIDDEN


@pytest.mark.parametrize("risk", ["low", "high"])
@pytest.mark.parametrize("revocation", [None, "grant", "credential"])
def test_claimed_admission_survives_lock_wait_but_checks_revocation(system, paths, monkeypatch, tmp_path, risk, revocation):
    from contextlib import contextmanager
    from types import SimpleNamespace
    import time
    from boxmunge.api import authorization
    from boxmunge.api.job_worker import run_job, _Worker
    from boxmunge.api.passkeys import PasskeyStore
    from tests.api.test_job_worker import _stat

    invoker, auth, device, session, doc = system
    action = invoker._registry.get("project.backup" if risk == "low" else "project.pause")
    calls = []
    result = {"snapshot": "fixture.age"} if risk == "low" else {}
    invoker._registry._actions[action.name] = replace(action, handler=lambda p, c: calls.append(c.principal) or result)
    kwargs = {"session_proof": make_proof(KEY, session, "dashboard")} if risk == "low" else {"approval": approved(auth, device)}
    job = invoker.invoke(action.name, {"project": "myapp"}, PLUGIN, **kwargs).data
    clock = [time.time()]
    monkeypatch.setattr(authorization, "time", SimpleNamespace(time=lambda: clock[0]))
    def verify(p, record, plan, action):
        return verify_worker(p, record, plan, action, grants=auth.grants,
                             public_key=auth.key.public_key(), sessions=auth.sessions)
    monkeypatch.setattr("boxmunge.api.ui_keys.worker_verifier", verify)

    @contextmanager
    def busy_project(self, project, events):
        # The job was claimed while fresh; the bounded lock wait finishes
        # after its original admission deadline.
        clock[0] += 300
        if revocation == "grant":
            doc["plugins"]["dashboard"]["revision"] = "r2"
            (paths.config / "plugins.yml").write_text(yaml.safe_dump(doc))
        elif revocation == "credential":
            if risk == "low":
                auth.sessions.revoke(session)
            else:
                PasskeyStore(paths)._write([])
        yield
    monkeypatch.setattr(_Worker, "_project_lock", busy_project)
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
    (proc / str(os.getpid())).mkdir()
    (proc / str(os.getpid()) / "stat").write_text(_stat(777))
    assert run_job(paths, job["id"], invoker._registry, StubHost(), proc=proc) == 0
    record = JobStore(paths, proc=proc, result_schemas=invoker._result_schema_of).get(job["id"])
    assert record["state"] == ("succeeded" if revocation is None else "failed")
    assert calls == ([PLUGIN] if revocation is None else [])
    if revocation is not None:
        assert "expired" not in record["error"]["message"]


def test_claim_receipt_cannot_be_reused_by_another_worker(system, paths, monkeypatch):
    import time
    from types import SimpleNamespace
    from boxmunge.api import authorization
    invoker, auth, device, _, _ = system
    job = invoker.invoke("project.pause", {"project": "myapp"}, PLUGIN, approved(auth, device)).data
    job = {**job, "state": "running", "worker": {"pid": 1, "boot_id": "boot", "start_time": 1}}
    plan = read(paths, job)["plan"]
    def verify(record):
        return verify_worker(paths, record, plan, invoker._registry.get("project.pause"),
            grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)
    verify(job)
    monkeypatch.setattr(authorization, "time", SimpleNamespace(time=lambda: time.time() + 300))
    verify(job)
    with pytest.raises(StateError, match="another worker"):
        verify({**job, "worker": {**job["worker"], "pid": 2}})
