# SPDX-License-Identifier: Apache-2.0
import copy
import fcntl
import json
import os
import socket
import sys
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from boxmunge.admin_manifest import arguments, contract
from boxmunge.admin_overlay import checked_model, mounts
from boxmunge.api import job_writer
from boxmunge.api.admission import read
from boxmunge.api.app_worker import AppWorkerService
from boxmunge.api.authorization import verify_worker
from boxmunge.api.result import ActionError
from boxmunge.api.sessions import make_proof
from boxmunge.api.worker_identity import WorkerIdentity
from boxmunge.app_bridge import AppRelay, resolve
from boxmunge.app_keys import AppKeys
from boxmunge.app_transport import TransportError, UnixTransport
from boxmunge.bind_sources import BindSourceError
from boxmunge.lock_file import LockFile
from boxmunge.state import StateError
from tests.api import test_plugin_authorization as shared
from tests.api.test_job_worker import _stat
from tests.userns_helpers import S, ready_box

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk/python"))
from boxmunge_admin import verify_request  # noqa: E402
from boxmunge_admin.verify import decode  # noqa: E402

system = shared.system
SCHEMA = {"type": "object", "properties": {"message": {"type": "string"}}, "required": ["message"], "additionalProperties": False}
MANIFEST = {"project": "myapp", "services": {"web": {"port": 8000}}, "admin": {"service": "web", "data": {"stats": {"path": "/admin/stats"}},
    "actions": {"refresh": {"path": "/admin/refresh", "description": "Refresh counters", "risk": "low", "params_schema": SCHEMA},
                "erase": {"path": "/admin/erase", "description": "Erase counters", "params_schema": SCHEMA}}}}


@pytest.fixture
def keys(paths, monkeypatch):
    ready_box(paths, monkeypatch)
    paths.audit_log.touch(exist_ok=True)
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "run/apps")
    def runtime(project, uid, gid):
        keys.socket_dir(project).mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(keys, "_runtime", runtime)
    keys.provision("myapp", 1000, 0, S)
    return keys


def test_key_lifecycle_preserves_audience_during_rotation(keys):
    first = keys.public("myapp")
    assert keys.provision("myapp", 1000, 0, S) == first
    assert keys.signer("myapp")
    rotated = keys.provision("myapp", 1000, 0, S, rotate=True)
    assert first["project"] == rotated["project"] and first["keys"] != rotated["keys"]
    keys.private_path("myapp").unlink()
    with pytest.raises(StateError, match="Partial"):
        keys.provision("myapp", 1000, 0, S)
    assert keys.provision("myapp", 1000, 0, S, rotate=True)["project"] == first["project"]
    assert keys.private_path("myapp").stat().st_mode & 0o777 == 0o600
    assert keys.public_dir("myapp").joinpath("keys.json").stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("change", [lambda x: x.update(socket="docker.sock"), lambda x: x.update(url="http://app"),
    lambda x: x["actions"]["erase"].update(path="/../erase"), lambda x: x["data"]["stats"].update(max_bytes=True),
    lambda x: x["actions"]["erase"].update(params_schema={**SCHEMA, "secret": True})])
def test_bad_declarations_are_refused(change):
    doc = copy.deepcopy(MANIFEST)
    change(doc["admin"])
    with pytest.raises((ValueError, TypeError)):
        contract(doc)


def test_risk_and_canonical_arguments():
    doc = copy.deepcopy(MANIFEST)
    doc["admin"]["actions"]["erase"]["risk"] = "unknown"
    assert contract(doc)["actions"]["erase"]["risk"] == "high"
    assert arguments('{"message":"café"}', SCHEMA) == '{"message":"café"}'.encode()
    for text in ('{"message":"x","risk":"low"}', '{"message":"x","message":"y"}', '{"message":NaN}'):
        with pytest.raises(ValueError):
            arguments(text, SCHEMA)


def test_only_exact_private_mounts_bypass_project_walk(paths, keys):
    service, _, volumes = mounts(paths, MANIFEST, keys=keys)
    model = {"services": {service: {"user": "1000:0", "volumes": volumes}}}
    assert checked_model(paths, MANIFEST, model, keys=keys)["services"][service]["volumes"] == []
    assert model["services"][service]["volumes"] == volumes
    for field, value in (("read_only", True), ("source", "/var/run/docker.sock"), ("target", "/secret")):
        changed = copy.deepcopy(model)
        changed["services"][service]["volumes"][0][field] = value
        with pytest.raises(BindSourceError):
            checked_model(paths, MANIFEST, changed, keys=keys)
    changed = copy.deepcopy(model)
    changed["services"]["other"] = {"volumes": [volumes[0]]}
    with pytest.raises(BindSourceError):
        checked_model(paths, MANIFEST, changed, keys=keys)


@pytest.mark.parametrize("name", ["refresh", "erase"])
def test_real_admission_worker_recheck_signed_envelope_and_send_once(system, paths, keys, monkeypatch, tmp_path, name):
    invoker, auth, device, session, _ = system
    paths.project_manifest("myapp").write_text(yaml.safe_dump(MANIFEST))
    paths.project_deploy_state("myapp").write_text('{"current_ref":"v1"}')
    action = invoker._registry.get("app.action")
    action = replace(action, resolve=lambda p, paths: resolve(p, paths, keys=keys))
    invoker._registry._actions[action.name] = action
    params = {"project": "myapp", "name": name, "arguments": '{"message":"café"}'}
    if name == "erase":
        with pytest.raises(ActionError):
            invoker.invoke(action.name, params, shared.PLUGIN, session_proof=make_proof(shared.KEY, session, "dashboard"))
        request = auth.ceremonies.request_approval(shared.PLUGIN, action.name, params)
        pending = auth.ceremonies.pending(request["approval_id"], "approve")
        auth.ceremonies.complete(pending["id"], "approve", device.response(shared.decode(pending["challenge"]), counter=2))
        job = invoker.invoke(action.name, params, shared.PLUGIN, {"approval_id": pending["id"]}).data
    else:
        job = invoker.invoke(action.name, params, shared.PLUGIN, session_proof=make_proof(shared.KEY, session, "dashboard")).data
    calls = []
    class Transport:
        def request(self, path, uid, gid, method, target, body, headers, timeout, cap):
            public = keys.public("myapp")
            verify_request(method, target, body, headers, audience=public["project"],
                keys={public["keys"][0]["id"]: decode(public["keys"][0]["public"], 32)}, claim_nonce=lambda *a: True)
            assert uid == S + 1000 and gid == S and json.loads(body) == {"message": "café"}
            assert headers["Boxmunge-Approval"] == job["id"]
            calls.append(target)
            return b'{"updated":true}'
    relay = AppRelay(paths, S, keys=keys, transport=Transport())
    proc = tmp_path / "proc"
    (proc / "sys/kernel/random").mkdir(parents=True)
    (proc / "sys/kernel/random/boot_id").write_text("boot-1\n")
    (proc / str(os.getpid())).mkdir()
    (proc / str(os.getpid()) / "stat").write_text(_stat(777))
    identity = WorkerIdentity("boot-1", os.getpid(), 777)
    job_writer.claim(paths, job["id"], identity, datetime.now(timezone.utc))
    def verify(p, record, plan, action):
        return verify_worker(p, record, plan, action, grants=auth.grants, public_key=auth.key.public_key(), sessions=auth.sessions)
    service = AppWorkerService(invoker, relay, os.getuid(), proc=proc, verify=verify)
    peer = (os.getpid(), os.getuid(), os.getgid())
    with pytest.raises(ActionError, match="not holding"):
        service.run(job["id"], peer)
    with LockFile(paths.project_lock_file("myapp")) as lock:
        lock.acquire(fcntl.LOCK_EX)
        with pytest.raises(ActionError, match="process"):
            service.run(job["id"], (os.getpid() + 1, os.getuid(), os.getgid()))
        assert service.run(job["id"], peer) == {"json": '{"updated":true}'}
        with pytest.raises(ActionError, match="already claimed"):
            service.run(job["id"], peer)
        # A changed key invalidates the pinned plan before another send.
        keys.provision = lambda *a, **k: None  # avoid taking the held lock
        paths.project_manifest("myapp").write_text(yaml.safe_dump({**MANIFEST, "note": "changed"}))
        with pytest.raises(ActionError, match="changed"):
            service.run(job["id"], peer)
    assert calls == [MANIFEST["admin"]["actions"][name]["path"]]
    assert read(paths, job)["plan"]["execution"]["targets"]["release"] == "v1"


@pytest.mark.parametrize("response,limit,delay", [(b'HTTP/1.0 302 Found\r\nContent-Type: application/json\r\n\r\n{}', 10, 0),
    (b'HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n{}', 10, 0),
    (b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n123456', 3, 0),
    (b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n', 100, .4)])
def test_transport_limits_and_absolute_deadline(monkeypatch, response, limit, delay):
    left, right = socket.socketpair()
    monkeypatch.setattr("boxmunge.app_transport.connect", lambda *a, **k: left)
    def server():
        try:
            # Drain the whole request first: closing with unread bytes resets the peer
            # (app_unreachable) when the client sends headers and body separately.
            data = b""
            while not data.endswith(b"{}"):
                data += right.recv(16384)
            right.sendall(response)
            time.sleep(delay)
        finally:
            right.close()
    thread = threading.Thread(target=server)
    thread.start()
    start = time.monotonic()
    try:
        with pytest.raises(TransportError) as exc:
            UnixTransport().request(Path("unused"), 1, 1, "POST", "/admin/test", b"{}", {}, 100, limit)
        assert exc.value.may_have_run
        expected = "app_timeout" if delay else "app_too_large" if limit == 3 else (
            "app_rejected" if b"302" in response else "app_bad_response")
        assert exc.value.code == expected
        assert time.monotonic() - start < .35
    finally:
        thread.join(1)


def test_probation_refuses_app_key_setup_before_writing_opt_in(paths, monkeypatch):
    from boxmunge.upgrade_state import write_probation
    ready_box(paths, monkeypatch)
    write_probation(paths, "0.13.0", "blue")
    with pytest.raises(ValueError, match="probation"):
        AppKeys(paths, owner=os.getuid()).provision("myapp", 1000, 1000, S)
    assert not (paths.config / "app-keys").exists()
    assert not (paths.state / "app-public-keys").exists()


def test_key_removal_revokes_signing_and_removes_only_verification_runtime(keys):
    keys.remove("myapp")
    assert not keys.private_path("myapp").exists()
    assert not keys.public_dir("myapp").exists()
    assert not keys.socket_dir("myapp").exists()
    with pytest.raises(StateError):
        keys.signer("myapp")
    keys.remove("myapp")
