# SPDX-License-Identifier: Apache-2.0
"""Deploy resolves public targets; the existing apid RPC owns signing."""
import copy
import errno
import json
import os
import socket
import threading
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.api import app_worker, server
from boxmunge.api.authorization import verify_worker
from boxmunge.api.job_worker import run_job
from boxmunge.api.jobs import JobStore
from boxmunge.api.plans import revalidate
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sessions import make_proof
from boxmunge.app_bridge import AppRelay, resolve
from tests.api import test_plugin_authorization as shared
from tests.api.test_job_worker import _stat
from tests.test_app_bridge import MANIFEST, decode, keys as keys_fixture, verify_request
from tests.userns_helpers import S

keys, system = keys_fixture, shared.system


@pytest.fixture
def declared(paths, keys, monkeypatch):
    paths.project_dir("myapp").mkdir(exist_ok=True)
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    paths.project_deploy_state("myapp").write_text('{"current_ref":"v1"}')
    # Fixture metadata belongs to the test account. Keep the real registry
    # resolver and the public/private read paths intact.
    monkeypatch.setattr("boxmunge.app_bridge.AppKeys", lambda paths: keys)
    return {"project": "myapp", "name": "erase", "arguments": '{"message":"café"}'}


@pytest.mark.parametrize("name", ["refresh", "erase"])
def test_deploy_job_completes_through_apid_with_private_key_eacces(
        system, paths, keys, declared, monkeypatch, tmp_path, name):
    invoker, auth, device, session, _ = system
    params = {**declared, "name": name}
    if name == "erase":
        request = auth.ceremonies.request_approval(shared.PLUGIN, "app.action", params)
        pending = auth.ceremonies.pending(request["approval_id"], "approve")
        auth.ceremonies.complete(pending["id"], "approve", device.response(
            shared.decode(pending["challenge"]), counter=2))
        job = invoker.invoke("app.action", params, shared.PLUGIN, {"approval_id": pending["id"]}).data
    else:
        job = invoker.invoke("app.action", params, shared.PLUGIN,
                             session_proof=make_proof(shared.KEY, session, "dashboard")).data

    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
    (proc / str(os.getpid())).mkdir()
    (proc / str(os.getpid()) / "stat").write_text(_stat(777))

    def verify(p, record, plan, action):
        return verify_worker(p, record, plan, action, grants=auth.grants,
                             public_key=auth.key.public_key(), sessions=auth.sessions)

    monkeypatch.setattr("boxmunge.api.ui_keys.worker_verifier", verify)
    worker_thread = threading.current_thread()
    from boxmunge import app_keys
    original = app_keys.key_bytes
    denied, signed, sent = [], [], []

    def private_read(path, **kwargs):
        if threading.current_thread() is worker_thread:
            denied.append(path)
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        signed.append(path)
        return original(path, **kwargs)

    monkeypatch.setattr(app_keys, "key_bytes", private_read)
    # Simulate deploy's filesystem denial, independently of the test host UID.
    with pytest.raises(PermissionError):
        keys.signer("myapp")
    denied.clear()

    class Transport:
        def request(self, path, uid, gid, method, target, body, headers, timeout, cap):
            assert threading.current_thread() is not worker_thread
            public = keys.public("myapp")
            verify_request(method, target, body, headers, audience=public["project"],
                           keys={key["id"]: decode(key["public"], 32) for key in public["keys"]},
                           claim_nonce=lambda *args: True)
            assert (uid, gid) == (S + 1000, S)
            assert method == "POST" and target == MANIFEST["admin"]["actions"][name]["path"]
            assert json.loads(body) == {"message": "café"}
            assert headers["Boxmunge-Approval"] == job["id"]
            sent.append(target)
            return b'{"updated":true}'

    relay = AppRelay(paths, S, keys=keys, transport=Transport())
    # Kernel credentials are simulated for portability to non-Linux hosts.
    deploy_uid = 1001
    monkeypatch.setattr(app_worker, "_peer_credentials",
                        lambda connection: (os.getpid(), deploy_uid, deploy_uid))
    service = app_worker.AppWorkerService(invoker, relay, deploy_uid, proc=proc, verify=verify)
    # Exercise the real HTTP client, request handler and signing service over
    # a connected Unix pair; no listening socket or Linux account is needed.
    left, right = socket.socketpair()
    class ConnectedPeer:
        def connect(self, path):
            assert path == str(app_worker.SOCKET)

        def __getattr__(self, name):
            return getattr(left, name)

    monkeypatch.setattr(app_worker, "socket", SimpleNamespace(
        socket=lambda *args: ConnectedPeer(), AF_UNIX=socket.AF_UNIX,
        SOCK_STREAM=socket.SOCK_STREAM, SO_PEERCRED=17))
    app = app_worker.AppWorkerApiApp(invoker, service)
    host = SimpleNamespace(app=app, access_log=False)
    thread = threading.Thread(target=server._RequestHandler, args=(right, "worker", host))
    thread.start()
    try:
        assert run_job(paths, job["id"], invoker._registry, invoker._host, proc=proc) == 0
    finally:
        left.close()
        thread.join(2)
        right.close()
    assert not thread.is_alive()
    result = JobStore(paths, result_schemas=invoker._result_schema_of).get(job["id"])
    assert result["state"] == "succeeded", result
    assert result["result"] == {"json": '{"updated":true}'}
    assert not denied and signed == [keys.private_path("myapp")] and len(sent) == 1
    assert keys.private_path("myapp").stat().st_mode & 0o777 == 0o600
    assert keys.private_path("myapp").parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("change", ["project", "app", "endpoint", "method", "parameters", "service", "key"])
def test_revalidation_refuses_changed_app_target(paths, keys, declared, change):
    plan = resolve(declared, paths)
    params = dict(declared)
    if change == "project":
        params["project"] = "other"
    elif change == "app":
        params["name"] = "refresh"
    elif change == "parameters":
        params["arguments"] = '{"message":"different"}'
    elif change == "method":
        plan = copy.deepcopy(plan)
        plan["targets"]["method"] = "GET"
    elif change == "key":
        keys.provision("myapp", 1000, 0, S, rotate=True)
    else:
        manifest = copy.deepcopy(MANIFEST)
        if change == "endpoint":
            manifest["admin"]["actions"]["erase"]["path"] = "/admin/other"
        else:
            manifest["services"]["other"] = {"port": 8001}
            manifest["admin"]["service"] = "other"
        paths.project_manifest("myapp").write_text(yaml.safe_dump(manifest))
    with pytest.raises(ActionError) as caught:
        revalidate("app.action", params, paths, plan, resolver=resolve)
    assert caught.value.code is ErrorCode.STALE_APPROVAL


def test_interrupted_rotation_refuses_mismatched_signer_before_claim_or_send(paths, keys, declared, monkeypatch):
    from boxmunge import app_keys
    plan = resolve(declared, paths)
    original = app_keys.KeyFiles.write

    def interrupted(self, path, *args, **kwargs):
        if path == keys.public_dir("myapp") / "binding.json":
            raise OSError("interrupted before binding publication")
        return original(self, path, *args, **kwargs)

    monkeypatch.setattr(app_keys.KeyFiles, "write", interrupted)
    with pytest.raises(OSError, match="interrupted"):
        keys.provision("myapp", 1000, 0, S, rotate=True)
    # Public resolution can still match the old binding. The privileged
    # signer comparison must independently refuse before claiming the job.
    revalidate("app.action", declared, paths, plan, resolver=resolve)
    relay = AppRelay(paths, S, keys=keys, transport=SimpleNamespace(
        request=lambda *args: pytest.fail("mismatched signing key sent a request")))
    job_id = "01J" + "A" * 23
    with pytest.raises(ActionError) as caught:
        relay.action(declared, shared.PLUGIN, plan, job_id)
    assert caught.value.code is ErrorCode.STALE_APPROVAL
    assert "App signing key changed" in caught.value.message
    assert not (paths.config / "ui-state" / (job_id + ".app-request.json")).exists()


def test_unresolvable_target_logs_underlying_cause_and_preserves_refusal(paths, keys, declared, monkeypatch):
    from boxmunge import app_keys
    plan = resolve(declared, paths)
    original = app_keys.open_regular_nofollow

    def unreadable(path, *args, **kwargs):
        if path == keys.public_dir("myapp") / "binding.json":
            raise PermissionError(errno.EACCES, "Permission denied", str(path))
        return original(path, *args, **kwargs)

    monkeypatch.setattr(app_keys, "open_regular_nofollow", unreadable)
    with pytest.raises(ActionError) as caught:
        revalidate("app.action", declared, paths, plan, resolver=resolve)
    assert caught.value.code is ErrorCode.STALE_APPROVAL
    assert caught.value.message == (
        "The approved target cannot be resolved now. Nothing was run. "
        "Inspect the project and request a new approval.")
    records = [json.loads(line) for line in paths.log_file.read_text().splitlines()]
    record = next(record for record in records if record["component"] == "api-plans")
    assert record["level"] == "error" and record["project"] == "myapp"
    assert "app.action" in record["msg"] and "Permission denied" in record["msg"]
    assert "binding.json" in record["msg"]
    assert "PermissionError" in record["detail"]["traceback"]


def test_changed_key_logs_stale_approval_without_plan_contents(paths, keys, declared):
    plan = resolve(declared, paths)
    keys.provision("myapp", 1000, 0, S, rotate=True)
    with pytest.raises(ActionError) as caught:
        revalidate("app.action", declared, paths, plan, resolver=resolve)
    assert caught.value.code is ErrorCode.STALE_APPROVAL
    assert caught.value.message == (
        "Project state or the approved target changed. Nothing was run. "
        "Inspect the project and request a new approval.")
    records = [json.loads(line) for line in paths.log_file.read_text().splitlines()]
    records = [record for record in records if record["component"] == "api-plans"]
    assert len(records) == 1
    record = records[0]
    assert record["level"] == "error" and record["project"] == "myapp"
    assert "app.action" in record["msg"] and "stale_approval" in record["msg"]
    assert "changed" in record["msg"] and "Nothing was run" in record["msg"]
    assert "request a new approval" in record["msg"]
    assert declared["arguments"] not in json.dumps(record)
    assert plan["targets"]["key_id"] not in json.dumps(record)
