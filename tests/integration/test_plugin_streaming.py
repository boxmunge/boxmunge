# SPDX-License-Identifier: Apache-2.0
"""Real gate/Caddy streaming and ordinary-project HTTPS probes on private DNS.

All names/networks/containers are disposable. No host ports, trust stores,
Docker settings or external DNS are changed. TLS verification stays enabled.
"""
import json
import subprocess
import time
import uuid
from pathlib import Path

import pytest

from boxmunge import ui_caddy
from boxmunge.caddy import generate_caddy_config
from boxmunge.docker_run import docker_env
from boxmunge.plugin_overlay import ingress_network
from tests.gate_build_helpers import gate_build_args
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
PYTHON = "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"
CADDY = "caddy:2-alpine"


def docker(*args, check=True, timeout=60, input=None):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, env=docker_env(), input=input)
    if check:
        assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout if check else result


SERVER = r'''
import json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        plugin = os.environ.get('PLUGIN') == '1'
        self.send_response(200)
        if not plugin:
            body = os.environ['PROJECT'].encode()
            self.send_header('Content-Length', str(len(body)))
            self.end_headers(); self.wfile.write(body); return
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'none'")
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('X-Plugin-Header', 'publisher-owned')
        self.send_header('Set-Cookie', 'must-not-reach-browser=1')
        self.send_header('Service-Worker-Allowed', '/')
        self.end_headers()
        value = {'host': self.headers['Host'], 'cookie': self.headers.get('Cookie'),
                 'authorization': self.headers.get('Authorization'), 'proxy': self.headers.get('X-Gate-Proxy'),
                 'proof': bool(self.headers.get('X-Boxmunge-Session-Proof')) and self.headers.get('X-Boxmunge-Session-Proof') != 'forged'}
        self.wfile.write(('event: first\ndata: '+json.dumps(value)+'\n\n').encode()); self.wfile.flush()
        time.sleep(.5)
        self.wfile.write(b'event: second\ndata: {"done":true}\n\n'); self.wfile.flush()
    def log_message(self, *args): pass
ThreadingHTTPServer(('0.0.0.0', 8000), Handler).serve_forever()
'''

API = r'''
import json, os, socketserver
from http.server import BaseHTTPRequestHandler
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        value = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert self.path == '/v1/gate/session.check'
        assert value == {'host': 'custom-ui.example.test', 'session': 's'*43}
        body = json.dumps({'ok': True, 'data': {'plugin': os.environ['PLUGIN_NAME']}}).encode()
        self.send_response(200); self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self,*args): pass
os.umask(0o177)
socketserver.ThreadingUnixStreamServer('/tmp/api.sock', Handler).serve_forever()
'''

CLIENT = r'''
import json, ssl, time, urllib.error, urllib.request
context = ssl.create_default_context(cafile='/tmp/root.crt')
assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))
for host, expected in [('one.example.test','one'), ('two.example.test','two')]:
    for attempt in range(50):
        try:
            with opener.open('https://'+host+'/', timeout=2) as response:
                assert response.read().decode() == expected
            break
        except OSError:
            if attempt == 49: raise
            time.sleep(.1)
headers = {'Cookie': '__Host-boxmunge-session='+'s'*43, 'Authorization':'Bearer must-not-reach-plugin',
           'X-Boxmunge-Session-Proof':'forged', 'X-Gate-Proxy':'forged'}
request = urllib.request.Request('https://custom-ui.example.test/events',headers=headers)
start = time.monotonic()
with opener.open(request, timeout=3) as response:
    assert response.status == 200
    assert response.headers['Content-Security-Policy'] == "default-src 'none'; script-src 'none'"
    assert response.headers['Referrer-Policy'] == 'same-origin'
    assert response.headers['X-Plugin-Header'] == 'publisher-owned'
    assert response.headers.get('Cross-Origin-Opener-Policy') is None
    assert response.headers.get('Set-Cookie') is None and response.headers.get('Service-Worker-Allowed') is None
    assert response.readline() == b'event: first\n'
    value = json.loads(response.readline().decode().removeprefix('data: '))
    elapsed = time.monotonic()-start
    assert elapsed < .35, elapsed
    assert value == {'host':'custom-ui.example.test','cookie':None,'authorization':None,'proxy':None,'proof':True}, value
    assert response.readline() == b'\n'
    assert response.readline() == b'event: second\n'
try:
    opener.open(urllib.request.Request('https://custom-ui.example.test/worker.js',
                headers={**headers,'Service-Worker':'script'}), timeout=2)
except urllib.error.HTTPError as error:
    assert error.code == 403
else: raise AssertionError('service worker accepted')
print(json.dumps({'tls_own':True,'tls_sibling':True,'hostname_verified':True,'custom_host':True,
                  'plugin_headers':True,'stripping':True,'first_event_ms':round(elapsed*1000,3)}))
'''


def test_custom_plugin_sse_headers_and_project_own_sibling_https(tmp_path, monkeypatch):
    prefix = "bm-uistream-" + uuid.uuid4().hex[:10]
    proxy, gate_net, plugin_net = prefix + "-proxy", prefix + "-gate", ingress_network(prefix)
    gate, plugin, caddy = prefix + "-gate", prefix + "-plugin", prefix + "-caddy"
    one, two, image = prefix + "-one", prefix + "-two", "boxmunge.invalid/gate:" + prefix
    containers, networks = [], []
    config = tmp_path / "Caddyfile"
    monkeypatch.setattr(ui_caddy, "GATE_UPSTREAM", f"boxmunge-gate.{gate_net}:8000")
    # Actual production site generators; only disposable network names and
    # the internal certificate authority replace machine-specific settings.
    ui = ui_caddy.generate("auth.example.test", {"custom-ui.example.test": prefix}, "a" * 64, {})
    sites = [generate_caddy_config({"project": project, "hosts": [host], "services": {
        "web": {"port": 8000, "routes": [{"path": "/"}]}}})
        for project, host in ((one, "one.example.test"), (two, "two.example.test"))]
    config.write_text("{\n admin off\n local_certs\n auto_https disable_redirects\n}\n" + ui + "\n".join(sites))
    runtime = tmp_path / "gate"
    runtime.mkdir(mode=0o755)
    for name, data in {"gate.json": json.dumps({"auth_host": "auth.example.test", "hosts": {"custom-ui.example.test": prefix},
            "proof_key_file": "/config/proof", "proxy_token_file": "/config/proxy", "api_socket": "/tmp/api.sock"}),
            "proof": "p" * 32, "proxy": "a" * 64}.items():
        (runtime / name).write_text(data)
        (runtime / name).chmod(0o644)
    try:
        docker("build", "-q", "-t", image, *gate_build_args(), "-f", "gate/Dockerfile", str(Path.cwd()), timeout=120)
        for network in (proxy, gate_net, plugin_net):
            docker("network", "create", *(("--internal",) if network != proxy else ()), network)
            networks.append(network)
        def run(name, network, alias, selected_image, args, extra=()):
            containers.append(name)
            return docker("run", "-d", "--pull", "never", "--name", name, "--network", network,
                "--network-alias", alias, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", "64", "--memory", "128m", "--tmpfs", "/tmp:rw,nosuid,nodev,size=8m", *extra, selected_image, *args)
        run(gate, gate_net, "boxmunge-gate", image, (), ("--env", "PLUGIN_NAME=" + prefix, "--mount", f"type=bind,src={runtime},dst=/config,readonly"))
        docker("exec", "-d", gate, "python", "-c", API)
        run(plugin, plugin_net, "boxmunge-plugin-" + prefix, PYTHON, ("python", "-u", "-c", SERVER),
            ("--user", "62000:62000", "--env", "PLUGIN=1"))
        for name, project in ((one, "one"), (two, "two")):
            run(name, proxy, name + "-web", PYTHON, ("python", "-u", "-c", SERVER),
                ("--user", "1000:1000", "--env", "PROJECT=" + project))
        containers.append(caddy)
        docker("create", "--pull", "never", "--name", caddy, "--network", proxy,
            "--network-alias", "one.example.test", "--network-alias", "two.example.test",
            "--network-alias", "custom-ui.example.test", "--network-alias", "auth.example.test",
            "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--security-opt", "no-new-privileges",
            "--memory", "128m", "--pids-limit", "64", "--tmpfs", "/data:rw,size=16m", "--tmpfs", "/config:rw,size=8m",
            "--tmpfs", "/var/log/caddy:rw,size=8m", "--mount", f"type=bind,src={config},dst=/etc/caddy/Caddyfile,readonly", CADDY)
        docker("network", "connect", gate_net, caddy)
        docker("network", "connect", plugin_net, caddy)
        docker("start", caddy)
        root = "/data/caddy/pki/authorities/local/root.crt"
        for attempt in range(60):
            if docker("exec", caddy, "test", "-f", root, check=False).returncode == 0:
                break
            if attempt == 59:
                pytest.fail(docker("logs", caddy))
            time.sleep(.1)
        certificate = docker("exec", caddy, "cat", root)
        docker("exec", "-i", one, "python", "-c",
               "import sys; from pathlib import Path; Path('/tmp/root.crt').write_text(sys.stdin.read())", input=certificate)
        result = json.loads(docker("exec", one, "python", "-c", CLIENT, timeout=20).splitlines()[-1])
        assert all(result[key] for key in ("tls_own", "tls_sibling", "hostname_verified", "custom_host", "plugin_headers", "stripping"))
        print(json.dumps(result, sort_keys=True))
    finally:
        failures = []
        for command, timeout in ([(["rm", "-f", "-v", name], 20) for name in reversed(containers)] +
                                 [(["network", "rm", network], 15) for network in reversed(networks)] +
                                 [(["image", "rm", image], 15)]):
            removed = docker(*command, check=False, timeout=timeout)
            if removed.returncode and "no such" not in removed.stderr.lower():
                failures.append(removed.stderr)
        assert not failures, "Disposable resource cleanup failed: " + "; ".join(failures)
