# SPDX-License-Identifier: Apache-2.0
"""Explicit laptop controls demo. Never imported by an installed API.

Real admission, signatures, sessions and job files surround synthetic apps
and a software passkey. This is not authentication and must stay on loopback.
"""
import hashlib
import os
import secrets
import struct
import threading
from dataclasses import replace
from datetime import datetime, timezone

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from boxmunge.api import job_writer
from boxmunge.api.actions import build_registry
from boxmunge.api.admission import canonical, parse, read
from boxmunge.api.audit import AuditLog, audit_record
from boxmunge.api.authorization import PluginAuthorization, verify_worker
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.dev.fixture import require_fixture
from boxmunge.api.dev.fixture_host import FixtureHost
from boxmunge.api.invoke import Invoker
from boxmunge.api.job_events import EventLog
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plan_text import describe
from boxmunge.api.plans import revalidate
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.principal import Principal, Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.server import ApiApp, ok_body
from boxmunge.api.sessions import Sessions, make_proof
from boxmunge.api.webauthn import encode
from boxmunge.api.worker_identity import WorkerIdentity
from boxmunge.app_bridge import AppRelay, endpoint, resolve
from boxmunge.app_keys import AppKeys
from boxmunge.fileutil import atomic_write_text, project_lock
from boxmunge.paths import BoxPaths

RP = "fixture.example.test"
PARAMS = {"type": "object", "properties": {"amount": {"type": "integer", "minimum": 1, "maximum": 10}},
          "required": ["amount"], "additionalProperties": False}


class FakeApps(AppRelay):
    def __init__(self, paths, keys):
        super().__init__(paths, 0, keys=keys)
        self.counts = {}

    def data(self, params, principal):
        endpoint(self.paths, params, "data")  # refuse what the manifest does not declare
        return {"json": canonical({"count": self.counts.get(params["project"], 12), "fixture": True})}

    async def open_events(self, project, specification):
        import asyncio
        owner = self
        class SampleEvents:
            closed = False

            async def chunks(self):
                while not self.closed:
                    import time
                    payload = canonical({"project": project, "count": owner.counts.get(project, 12),
                                         "emitted_monotonic": time.monotonic(), "fixture": True})
                    yield ("event: changed\ndata: " + payload + "\n\n").encode()
                    await asyncio.sleep(0.5)

            def close(self):
                self.closed = True
        return SampleEvents()

    def action(self, params, principal, plan, job_id, **kwargs):
        self._claim(job_id, plan["targets"])
        value = parse(plan["targets"]["body"])["amount"]
        count = 0 if params["name"] == "reset" else self.counts.get(params["project"], 12) + value
        self.counts[params["project"]] = count
        return {"json": canonical({"count": count, "fixture": True})}


class ControlsApp(ApiApp):
    def __init__(self, invoker, principal, auth, device, session, *, local_projects=()):
        super().__init__(invoker, principal, mode="dev-controls")
        self.auth, self.device, self.session = auth, device, session
        self.local_projects = frozenset(local_projects)
        self.counter = 0
        self.approval_lock = threading.Lock()
        self.worker_slots = threading.BoundedSemaphore(4)

    def _route(self, method, path, body):
        if method == "GET" and path == "/v1/ui":
            return 200, ok_body({"mode": self._mode, "auth_origin": None, "fixture": True})
        if (method == "POST" and path == "/v1/dev/approval") or (method == "GET" and path.startswith("/v1/dev/approval/")):
            doc = {"approval_id": path.removeprefix("/v1/dev/approval/")} if method == "GET" else parse(body.decode()) if body else {}
            if not isinstance(doc, dict) or set(doc) != {"approval_id"}:
                raise ActionError(ErrorCode.INVALID_PARAMS, "Fixture approval needs one approval_id.")
            with self.approval_lock:
                record = self.auth.ceremonies.pending(doc["approval_id"], "approve")
                if method == "POST":
                    self.counter += 1
                    client = canonical({"type": "webauthn.get", "challenge": record["challenge"],
                        "origin": "https://" + RP, "crossOrigin": False}).encode()
                    data = hashlib.sha256(RP.encode()).digest() + b"\x05" + struct.pack(">I", self.counter)
                    response = {"rawId": encode(b"fixture-software-passkey"), "clientDataJSON": encode(client),
                        "authenticatorData": encode(data), "signature": encode(self.device.sign(data + hashlib.sha256(client).digest()))}
                    self.auth.ceremonies.complete(record["id"], "approve", response)
                payload = record["payload"]
                return 200, ok_body({"approval_id": record["id"], "plan": describe(payload["action"], payload["params"], payload["plan"]), "fixture": True,
                    **({"return_to": payload["return_to"]} if "return_to" in payload else {})})
        if method == "POST" and (path == "/v1/approvals" or path.startswith("/v1/actions/")):
            doc = parse(body.decode()) if body else {}
            # Simulate the gate's current login, not a browser-supplied proof.
            doc["session_proof"] = make_proof(self.auth.sessions.key, self.session, self._principal.name)
            status, response = super()._route(method, path, canonical(doc).encode())
            if status == 202 and self.worker_slots.acquire(blocking=False):
                threading.Thread(target=self._run, args=(response["data"]["id"],), daemon=True).start()
            return status, response
        return super()._route(method, path, body)

    def _run(self, job_id):
        paths, invoker = self._invoker.paths, self._invoker
        now = lambda: datetime.now(timezone.utc)
        events = None
        try:
            # Synthetic identity: fixture jobs finish synchronously under the
            # same locks. No Linux /proc, host command or Docker call is used.
            record = job_writer.claim(paths, job_id, WorkerIdentity("fixture", os.getpid(), 1), now())
            if record is None:
                return
            events = EventLog(paths, job_id)
            events.state("running")
            error, result = None, None
            try:
                action = invoker._registry.get(record["action"])
                params = parse(record["params"])
                principal, plan, evidence = verify_worker(paths, record, read(paths, record)["plan"], action,
                    grants=self.auth.grants, public_key=self.auth.key.public_key(), sessions=self.auth.sessions)
                if action.name != "app.action":
                    raise ActionError(ErrorCode.UNAVAILABLE, "This fixture controls demo runs only app actions. Platform changes need a real box.")
                with project_lock(params["project"], paths):
                    revalidate(action.name, params, paths, plan, resolver=action.resolve)
                    message = ("Calling the configured local admin listener; this action may change local app data."
                               if params["project"] in self.local_projects
                               else "Calling the synthetic app; no real app is changed")
                    events.step("fixture-app", "started", message)
                    result = invoker._app_relay.action(params, principal, plan, job_id, session=evidence["session"])
                    events.step("fixture-app", "succeeded")
            except Exception as exc:
                error = {"code": exc.code.value if isinstance(exc, ActionError) else "failed", "message": str(exc)}
            state = "failed" if error else "succeeded"
            job_writer.finish(paths, job_id, state=state, error=error, result=result, now=now(), result_schemas=invoker._result_schema_of)
            events.state(state)
            invoker._audit.append(audit_record(record["principal"], record["action"], state, params=parse(record["params"]), job=job_id))
        finally:
            if events:
                events.close()
            self.worker_slots.release()


def build(root, plugin, *, dev_apps=()):
    require_fixture(root)
    from boxmunge.api import root_state
    root_state.OWNER, root_state.GROUP = os.getuid(), os.getgid()
    paths = BoxPaths(root.resolve())
    from boxmunge.api.dev.local_apps import mappings
    configured = mappings(paths, dev_apps)
    audit = AuditLog(paths.audit_log, create=True)
    audit.append(audit_record("plugin:" + plugin, "fixture.controls", "accepted", params={"fixture": True}))
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / "dev/run/apps")
    projects = []
    for directory in sorted(paths.project_entries()):
        manifest_path = directory / "manifest.yml"
        if not manifest_path.is_file():
            continue
        doc = yaml.safe_load(manifest_path.read_text())
        default_admin = {"service": next(iter(doc["services"])), "data": {"stats": {"path": "/admin/stats"}},
                        "events": {"path": "/admin/events"}, "actions": {
            "increment": {"path": "/admin/increment", "description": "Add to the fixture counter", "risk": "low", "params_schema": PARAMS},
            "reset": {"path": "/admin/reset", "description": "Reset the fixture counter", "params_schema": PARAMS}}}
        if directory.name not in configured or "admin" not in doc:
            doc["admin"] = default_admin
        atomic_write_text(manifest_path, yaml.safe_dump(doc), refuse_link=True)
        keys.provision(directory.name, os.getuid(), os.getgid(), 0)
        projects.append(directory.name)
    registration = {"version": 1, "plugins": {plugin: {"revision": "fixture", "grant": {"shop": "operate"}, "all": "observe",
        "host": "ui.fixture.example.test", "uid": 62000}}}
    atomic_write_text(paths.config / "plugins.yml", yaml.safe_dump(registration), mode=0o600, refuse_link=True)
    # Fixture consent is explicit and lives only inside the marked dev tree.
    access = {"version": 1, "entries": {"shop": {plugin: {"tier": "operate", "origin": "explicit dev controls fixture"}}}}
    atomic_write_text(paths.config / "plugin-access.yml", yaml.safe_dump(access), mode=0o644, refuse_link=True)
    grants = PluginGrants(paths, owner=os.getuid())
    registry = build_registry()
    action = registry.get("app.action")
    registry._actions[action.name] = replace(action, resolve=lambda params, paths: resolve(params, paths, keys=keys))
    ceremonies = Ceremonies(paths, RP, registry, authorize_resource=grants.authorize)
    device = Ed25519PrivateKey.generate()
    public = device.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    store = PasskeyStore(paths)
    with root_state.lock(store.lock):
        store._write([{"credential_id": encode(b"fixture-software-passkey"), "algorithm": -8, "public_key": public,
            "counter": 0, "aaguid": "00" * 16, "label": "FIXTURE ONLY", "created": "fixture", "last_used": None}])
    sessions = Sessions(paths, secrets.token_bytes(32), credential_active=lambda _: True)
    session = sessions.exchange(sessions.issue_code(encode(b"fixture-software-passkey"), "ui.fixture.example.test", "0" * 64), "ui.fixture.example.test", "0" * 64)
    auth = PluginAuthorization(paths, grants, ceremonies, sessions, Ed25519PrivateKey.generate())
    host = FixtureHost(paths)
    proc = paths.root / "dev/proc"
    atomic_write_text(proc / "sys/kernel/random/boot_id", "fixture\n", refuse_link=True)
    atomic_write_text(proc / str(os.getpid()) / "stat", str(os.getpid()) + " (fixture) S " + "0 " * 18 + "1\n", refuse_link=True)
    host.job_proc = proc
    apps = FakeApps(paths, keys)
    if configured:
        from boxmunge.api.dev.local_apps import relay
        apps = relay(paths, keys, configured)
    invoker = Invoker(registry, paths, host, audit, served_tiers=frozenset({Tier.OBSERVE, Tier.OPERATE}),
        jobs=True, authorization=auth, app_relay=apps)
    return ControlsApp(invoker, Principal.plugin(plugin), auth, device, session, local_projects=configured)
