# SPDX-License-Identifier: Apache-2.0
"""Check host and plugin identities with real Unix peers in a private container."""
import json
import subprocess
import sys
import threading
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
import boxmunge.api.root_requests as root_requests

root = Path("/tmp/boxmunge-peer-test")
paths = BoxPaths(root)
for directory in (paths.config, paths.logs, paths.state):
    directory.mkdir(parents=True)
root.chmod(0o755)
paths.config.chmod(0o750)
paths.audit_log.touch()
uid = 162000
(paths.config / "plugins.yml").write_text(yaml.safe_dump({"version": 1, "plugins": {
    "dashboard": {"revision": "one", "grant": "observe", "projects": ["myapp"],
                  "host": "ui.example.com", "uid": 62000}}}))
(paths.config / "plugins.yml").chmod(0o600)
root_requests.remap_offset = lambda _: 100000
registry = build_registry()
grants = PluginGrants(paths)
ceremonies = Ceremonies(paths, "auth.example.com", registry, authorize_resource=grants.authorize)
sessions = Sessions(paths, bytes(32), credential_active=lambda _: True)
auth = PluginAuthorization(paths, grants, ceremonies, sessions, Ed25519PrivateKey.generate())
private = PasskeyStore(paths)
private._write([])
invoker = Invoker(registry, paths, LiveHost(paths), AuditLog(paths.audit_log, create=False), jobs=True, authorization=auth)
app = AppWorkerApiApp(invoker, AppWorkerService(invoker, None, 1000))
backend_path = root / "backend.sock"
server = UnixHTTPServer(backend_path, app, socket_mode=0o666)
thread = threading.Thread(target=server.serve_forever)
thread.start()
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
status, response = Frontend(Client(sys.argv[2])).handle("GET", "/v1/actions", None)
print(json.dumps({"uid": os.geteuid(), "status": status, "response": response, "private_denied": private_denied}))
'''
try:
    results = []
    for peer_uid in (uid, uid + 1):
        process = subprocess.run([sys.executable, "-c", code, str(peer_uid), str(backend_path), str(private.file)],
                                 check=True, capture_output=True, text=True, timeout=10)
        results.append(json.loads(process.stdout))
    assert results[0]["status"] == 200, results
    assert results[0]["response"]["data"]["principal"] == "plugin:dashboard", results
    assert results[1]["status"] == 403, results
    assert all(result["private_denied"] for result in results), results
    print(json.dumps({"peer_mapping": True, "private_state": True, "frontend_uid": uid}))
finally:
    server.shutdown()
    server.server_close()
    thread.join(5)
