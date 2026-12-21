# SPDX-License-Identifier: Apache-2.0
"""Check host and plugin identities with real Unix peers in a private container."""
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from boxmunge.api.actions import build_registry
from boxmunge.api.app_worker import AppWorkerApiApp, AppWorkerService
from boxmunge.api.audit import AuditLog
from boxmunge.api.authorization import PluginAuthorization
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.host import LiveHost
from boxmunge.api.invoke import Invoker
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.server import UnixHTTPServer
from boxmunge.api.sessions import Sessions
from boxmunge.paths import BoxPaths
from apid_privileges_fixture import setup_access
import boxmunge.api.root_requests as root_requests
import boxmunge.userns.offset as userns_offset

root = Path("/tmp/boxmunge-peer-test")
paths = BoxPaths(root)
for directory in (paths.config, paths.logs, paths.state):
    directory.mkdir(parents=True)
root.chmod(0o755)
paths.config.chmod(0o750)
paths.audit_log.touch()
# The box's recorded remap offset (a multiple of 65536), as setup writes it to
# boxmunge.yml; the plugin's host uid is that offset plus its registered uid.
offset = 16 * 65536  # 1048576, a typical offset setup allocates
uid = offset + 62000
paths.config_file.write_text(yaml.safe_dump({"userns": {"name": "boxmunge-remap", "offset": offset}}))
paths.config_file.chmod(0o600)
setup_access(paths)
root_requests.required_offset = lambda _: offset
userns_offset.required_offset = lambda _: offset
registry = build_registry()
grants = PluginGrants(paths)
ceremonies = Ceremonies(paths, "auth.example.com", registry, authorize_resource=grants.authorize)
sessions = Sessions(paths, bytes(32), credential_active=lambda _: True)
auth = PluginAuthorization(paths, grants, ceremonies, sessions, Ed25519PrivateKey.generate())
private = PasskeyStore(paths)
private._write([])
host = LiveHost(paths)
host.health_report = lambda: {"healthy": True, "exit_code": 0, "checks": []}
paths.jobs_queue.mkdir(parents=True)
invoker = Invoker(registry, paths, host, AuditLog(paths.audit_log, create=False), jobs=True, authorization=auth)
app = AppWorkerApiApp(invoker, AppWorkerService(invoker, None, 1000))
backend_path = root / "backend.sock"
server = UnixHTTPServer(backend_path, app, socket_mode=0o666)
thread = threading.Thread(target=server.serve_forever)
thread.start()
from boxmunge.api import sse
sse.FLEET_POLL_INTERVAL = 3600
sse.HEARTBEAT_INTERVAL = 3600
code = '''import json, os, sys
from boxmunge.api.frontend import Frontend
from boxmunge.api.local_rpc import Client
uid = int(sys.argv[1])
os.setgroups([])
os.setgid(uid)
os.setuid(uid)
try:
    open(sys.argv[3]).read()
except PermissionError:
    private_denied = True
else:
    private_denied = False
front = Frontend(Client(sys.argv[2]))
status, response = front.handle("GET", "/v1/actions", None)
blocked = []
for action, params in (("app.action", {"project":"other","name":"reset","arguments":"{}"}),
                       ("app.action", {"project":"unlisted","name":"reset","arguments":"{}"}),
                       ("security.summary", {})):
    blocked.append(front.handle("POST", "/v1/actions/"+action, json.dumps({"params":params}).encode())[0])
health_status = front.handle("POST", "/v1/actions/health.get", b'{"params":{}}')[0]
approval_status = front.handle("POST", "/v1/approvals", json.dumps({"action":"project.pause",
    "params":{"project":"other"}, "session_proof":"unused"}).encode())[0]
from boxmunge.api.result import ActionError
try:
    stream = front.event_stream('/v1/events', None)
except ActionError as error:
    stream_status, stream_message = error.http_status, error.message
else:
    stream_status, stream_message = 200, None
    stream.close()
print(json.dumps({"uid": os.geteuid(), "status": status, "response": response, "private_denied": private_denied, "stream_status": stream_status, "stream_message": stream_message, "blocked":blocked, "health_status":health_status, "approval_status":approval_status}))
'''
try:
    results = []
    for peer_uid in (uid, uid + 1):
        process = subprocess.run([sys.executable, "-c", code, str(peer_uid), str(backend_path), str(private.file)],
                                 check=True, capture_output=True, text=True, timeout=10)
        results.append(json.loads(process.stdout))
    assert results[0]["status"] == 200, results
    assert results[0]["response"]["data"]["principal"] == "plugin:dashboard", results
    # An unregistered local uid is refused before any handler or lease.
    unregistered = "This UID is not a registered active plugin. Inspect plugin list over SSH."
    assert results[1]["status"] == 503 and results[1]["response"]["error"]["message"] == unregistered, results
    assert results[0]["blocked"] == [403, 403, 403] and results[0]["approval_status"] == 403, results
    assert [result["health_status"] for result in results] == [200, 503], results
    actions = {entry["name"]:entry for entry in results[0]["response"]["data"]["actions"]}
    assert actions["project.pause"]["project_tiers"] == {"myapp":"manage"}, results
    assert actions["project.get"]["project_tiers"] == {"myapp":"observe", "other":"observe"}, results
    assert [result["stream_status"] for result in results] == [200, 503], results
    assert results[1]["stream_message"] == unregistered, results
    assert all(result["private_denied"] for result in results), results
    approval = ceremonies._issue("approve", {"principal": "plugin:dashboard", "action": "project.pause",
        "params": {"project": "myapp"}, "plan": {"state": {}}}, 120)
    stream_code = """import json, os, sys, threading
from boxmunge.api.frontend import Frontend
from boxmunge.api.local_rpc import Client
uid = int(sys.argv[2])
os.setgroups([])
os.setgid(uid)
os.setuid(uid)
stream = Frontend(Client(sys.argv[1])).event_stream('/v1/events', None)
raw = b''
try:
    for chunk in stream.frames(threading.Event()):
        raw += chunk
        if b'"status":"pending"' in raw:
            print('ready', flush=True)
            raw = b''
        if b'"status":"approved"' in raw:
            print('approved', flush=True)
            break
finally:
    stream.close()
"""
    child = subprocess.Popen([sys.executable, "-c", stream_code, str(backend_path), str(uid)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert child.stdout.readline().strip() == "ready"
        started = time.monotonic()
        writer = """import sys
from boxmunge.api.ceremonies import Ceremonies
from boxmunge.api.actions import build_registry
from boxmunge.paths import BoxPaths
from pathlib import Path
store = Ceremonies(BoxPaths(Path(sys.argv[1])), 'auth.example.com', build_registry(), authorize_resource=lambda *a: None)
from boxmunge.api.ceremonies import exclusive_lock
with exclusive_lock(store.lock):
    records = store._read()
    records[sys.argv[2]]['status'] = 'approved'
    records[sys.argv[2]]['used'] = True
    store._write(records)
"""
        subprocess.run([sys.executable, "-c", writer, str(root), approval["id"]], check=True, timeout=5)
        out, err = child.communicate(timeout=5)
        assert child.returncode == 0 and "approved" in out, out + err
        assert time.monotonic() - started < 5
    finally:
        child.kill() if child.poll() is None else None
        child.wait(timeout=5)
    print(json.dumps({"peer_mapping": True, "private_state": True, "frontend_uid": uid, "approval_push": True, "mixed_tiers": True}))
finally:
    server.shutdown()
    server.server_close()
    thread.join(5)
