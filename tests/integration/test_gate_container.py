# SPDX-License-Identifier: Apache-2.0
"""Bounded gate image hardening and Caddy syntax qualification."""
import json
import subprocess
import uuid
from pathlib import Path

import pytest

from boxmunge.ui_caddy import generate
from tests.gate_build_helpers import gate_build_args
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
BASE = "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"


# The Caddy image fresh installs seed (caddy/floor/compose.yml), by digest.
CADDY = "caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"

def docker(*args, input=None, timeout=90):
    result = subprocess.run(["docker", *args], input=input, text=True, capture_output=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_gate_image_readonly_and_private(tmp_path):
    image = "boxmunge.invalid/gate:qualification-" + uuid.uuid4().hex[:12]
    container = "bm-gate-" + uuid.uuid4().hex[:12]
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o755)
    config = {"auth_host": "auth.example.com", "hosts": {"ui.example.com": "dashboard"},
              "proof_key_file": "/config/proof", "proxy_token_file": "/config/proxy", "api_socket": "/run/apid/api.sock"}
    for name, body in (("gate.json", json.dumps(config).encode()), ("proof", b"p" * 32), ("proxy", b"a" * 64)):
        file = runtime / name
        file.write_bytes(body)
        file.chmod(0o644)  # disposable, non-secret test material
    try:
        docker("build", "-q", "-t", image, *gate_build_args(), "-f", "gate/Dockerfile", str(Path.cwd()), timeout=120)
        docker("run", "-d", "--name", container, "--network", "none", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges:true", "--pids-limit", "64", "--memory", "128m",
               # Only a stub apid's socket; the root filesystem stays read-only.
               "--tmpfs", "/run/apid:uid=65530,gid=65530,mode=0700,size=64k",
               "--mount", f"type=bind,src={runtime},dst=/config,readonly", image)
        script = '''import json, os, socketserver, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler
def login():
    request = urllib.request.Request('http://127.0.0.1:8000/login',
        headers={'Host': 'auth.example.com', 'X-Gate-Proxy': 'a' * 64})
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=1)
for attempt in range(40):
    try:
        login()
    except urllib.error.HTTPError as error:
        assert error.code == 503 and b'cannot reach apid' in error.read(), error
        break
    except OSError:
        if attempt == 39: raise
        time.sleep(.05)
else:
    raise AssertionError('the login page rendered without apid')
seen = []
class Stub(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        seen.append(self.path)
        if self.path == '/v1/gate/appearance.get':
            # Not the built-in default (graphite/dark), so the page proves the stub was read.
            status, doc = 200, {'ok': True, 'data': {'theme': 'phosphor', 'mode': 'light'}}
        else:
            status, doc = 404, {'ok': False, 'error': {'code': 'not_found', 'message': 'stub: ' + self.path}}
        body = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
class UnixHTTP(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    def get_request(self):
        connection, _ = self.socket.accept()
        return connection, ('local', 0)
stub = UnixHTTP('/run/apid/api.sock', Stub)
threading.Thread(target=stub.serve_forever, daemon=True).start()
for attempt in range(40):
    try:
        response = login()
        break
    except OSError as error:
        if attempt == 39:
            raise AssertionError(f'login never rendered ({error}); the stub apid saw {seen}') from error
        time.sleep(.05)
assert os.getuid() == 65530
import importlib.util
assert importlib.util.find_spec("gate.dev") is None
assert not os.path.exists("/app/gate/dev_static")
import subprocess
refused = subprocess.run(["python", "-m", "gate", "--dev", "--bind", "127.0.0.1"], capture_output=True, timeout=3)
assert refused.returncode != 0 and b"unrecognized arguments" in refused.stderr
assert 'frame-ancestors' in response.headers['Content-Security-Policy']
assert '__Host-boxmunge-csrf=' in response.headers['Set-Cookie']
page = response.read()
assert b'gate.js' in page
assert b'data-theme="phosphor" data-mode="light"' in page, 'the page did not use the stub appearance'
assert set(seen) == {'/v1/gate/appearance.get'}, seen
assert response.headers['Cross-Origin-Opener-Policy'] == 'same-origin'
import http.client
c = http.client.HTTPConnection('127.0.0.1', 8001, timeout=1)
c.request('GET', '/forward-auth', headers={'Host': 'ui.example.com', 'X-Gate-Proxy': 'a' * 64,
    'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document'})
r = c.getresponse()
assert r.status == 303
assert '__Host-boxmunge-login-nonce=' in r.headers['Set-Cookie']
assert 'nonce_hash=' in r.headers['Location']
c.close()
try: open('/app/planted', 'w')
except OSError: pass
else: raise AssertionError('root filesystem is writable')
assert not os.path.exists('/var/run/docker.sock')
assert not os.path.exists('/config/passkeys.json')
print('gate confinement passed')
'''
        try:
            assert "gate confinement passed" in docker("exec", container, "python", "-c", script)
        except AssertionError as exc:
            logs = subprocess.run(["docker", "logs", container], capture_output=True, text=True, timeout=5)
            state = subprocess.run(["docker", "inspect", "--format", "{{.State.Status}} {{.Config.Entrypoint}} {{.Config.Cmd}}", container],
                                   capture_output=True, text=True, timeout=5)
            raise AssertionError(logs.stdout + logs.stderr + state.stdout) from exc
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], capture_output=True, timeout=15)
        subprocess.run(["docker", "image", "rm", image], capture_output=True, timeout=15)


@pytest.mark.parametrize("args", [[], ["--build-arg", "BOXMUNGE_GATE_SOURCES=" + "0" * 64]],
                         ids=["no digest", "other sources"])
def test_the_gate_build_refuses_sources_other_than_the_installed_ones(args):
    """What a stale BuildKit context looks like to the build: the copied
    sources do not have the digest the install wrote to gate/.env."""
    image = "boxmunge.invalid/gate:stale-" + uuid.uuid4().hex[:12]
    result = subprocess.run(["docker", "build", "-q", "-t", image, *args, "-f", "gate/Dockerfile", str(Path.cwd())],
                            capture_output=True, text=True, timeout=120)
    subprocess.run(["docker", "image", "rm", image], capture_output=True, timeout=15)
    assert result.returncode != 0
    assert ("is not set" if not args else "Docker reused a stale build context") in result.stderr


def test_generated_gate_caddy_config_is_valid():
    config = generate("auth.example.com", {"ui.example.com": "dashboard"}, "a" * 64, {})
    result = docker("run", "--rm", "-i", "--network", "none", CADDY, "caddy", "adapt",
                    "--config", "/dev/stdin", "--adapter", "caddyfile", "--validate", input=config)
    assert '"apps"' in result
    assert 'Service-Worker' in result and 'Set-Cookie' in result
    assert ':8001' in result


def _routes_for(adapted, host):
    """(index, route) of each top-level route of the HTTPS server whose host
    matcher names `host`, in Caddy's evaluation order."""
    import json
    servers = json.loads(adapted)["apps"]["http"]["servers"]
    [server] = [s for s in servers.values() if ":443" in s["listen"]]
    return [(i, route) for i, route in enumerate(server["routes"])
            for match in route.get("match", []) if host in match.get("host", [])]


def test_a_project_wildcard_cannot_serve_a_failed_or_removing_plugin_host():
    import json
    project = '*.example.com {\n    respond "project app" 200\n}\n'
    for held in ({"dash.example.com": "dashboard"}, {}):
        config = project + generate("auth.example.com", {"ui.example.com": "other"}, "a" * 64, held)
        adapted = docker("run", "--rm", "-i", "--network", "none", CADDY, "caddy", "adapt",
                         "--config", "/dev/stdin", "--adapter", "caddyfile", "--validate", input=config)
        exact, wildcard = _routes_for(adapted, "dash.example.com"), _routes_for(adapted, "*.example.com")
        assert wildcard
        if not held:
            assert exact == []  # unheld, the project's wildcard would answer for it
            continue
        # Caddy evaluates the held host's exact site first, and it answers 503 itself.
        assert exact and exact[0][0] < wildcard[0][0]
        body = json.dumps(exact[0][1])
        assert '"status_code": 503' in body and "reverse_proxy" not in body


CADDYFILE = ("{\n    local_certs\n}\n\n"
             "import /etc/caddy/ui-sites/*.conf\nimport /etc/caddy/sites/*.conf\n")


def _adapt_as_other_user(ui_files, project_files):
    """`caddy adapt --validate` of the box's Caddyfile shape, run as a user
    that is neither the files' owner nor in their group (as remapped Caddy
    reads them): the UI's sites root's, 0755/0644, the project sites
    beside them. (exit code, the adapted JSON, Caddy's log)."""
    lines = ["set -e", "mkdir -p /etc/caddy/ui-sites /etc/caddy/sites"]
    files = {"/etc/caddy/Caddyfile": CADDYFILE,
             **{f"/etc/caddy/ui-sites/{n}": t for n, t in ui_files.items()},
             **{f"/etc/caddy/sites/{n}": t for n, t in project_files.items()}}
    for i, (path, text) in enumerate(files.items()):
        lines += [f"cat > {path} <<'BOXMUNGE_EOF_{i}'", text.rstrip("\n"), f"BOXMUNGE_EOF_{i}"]
    lines += ["chown -R 0 /etc/caddy", "chgrp -R 0 /etc/caddy", "chmod 755 /etc/caddy/ui-sites /etc/caddy/sites",
              "chmod 644 /etc/caddy/Caddyfile", "find /etc/caddy -name '*.conf' -exec chmod 644 {} +",
              "exec su -s /bin/sh nobody -c 'HOME=/tmp XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config "
              "caddy adapt --config /etc/caddy/Caddyfile --adapter caddyfile --validate'"]
    result = subprocess.run(["docker", "run", "--rm", "-i", "--label", "boxmunge-test=ui-sites",
                             "--network", "none", CADDY, "sh"], input="\n".join(lines) + "\n",
                            text=True, capture_output=True, timeout=90)
    return result.returncode, result.stdout, result.stderr


def test_the_ui_sites_import_keeps_their_exact_hosts_ahead_of_a_project_wildcard():
    ui = generate("auth.example.com", {"ui.example.com": "dashboard"}, "a" * 64,
                  {"dash.example.com": "old"})
    project = {"shop.conf": '*.example.com {\n    respond "project app" 200\n}\n'}
    code, adapted, log = _adapt_as_other_user({"boxmunge-ui.conf": ui}, project)
    assert code == 0, log
    wildcard = _routes_for(adapted, "*.example.com")
    assert wildcard
    for host in ("auth.example.com", "ui.example.com", "dash.example.com"):
        exact = _routes_for(adapted, host)
        assert exact and exact[0][0] < wildcard[0][0], host


def test_an_empty_ui_sites_directory_is_valid_and_a_duplicate_ui_file_is_not():
    project = {"shop.conf": 'shop.example.com {\n    respond "project app" 200\n}\n'}
    code, adapted, log = _adapt_as_other_user({}, project)
    assert code == 0, log
    assert _routes_for(adapted, "shop.example.com")
    # Why the move from caddy/sites never leaves both files on disk.
    ui = generate("auth.example.com", {}, "a" * 64, {})
    code, _, log = _adapt_as_other_user({"boxmunge-ui.conf": ui}, {"boxmunge-ui.conf": ui})
    assert code != 0 and "auth.example.com" in log, log


# What a file in deploy's caddy/sites could name, and where Caddy, unguarded,
# sorts it against the UI's exact sign-in site: "first" takes the sign-in
# origin, "after" leaves the gate first; the trailing-dot form gets a host
# matcher of its own ("auth.example.com."), which sorts first but which the
# sign-in origin's requests do not use. The guard refuses every one.
RESERVED_FORMS = {
    "auth.example.com/*": "first", "auth.example.com/login*": "first",
    "https://auth.example.com": "after", "auth.example.com" ":443": "after",
    "AUTH.EXAMPLE.COM": "after", "http://auth.example.com": "after",
    "auth.example.com.": "after",
}


@pytest.mark.parametrize("address", RESERVED_FORMS)
def test_where_caddy_unguarded_sorts_each_form_of_the_sign_in_host(address):
    ui = generate("auth.example.com", {}, "a" * 64, {})
    project = f'{address} {{\n    respond "not the gate" 200\n}}\n'
    code, adapted, log = _adapt_as_other_user({"boxmunge-ui.conf": ui}, {"zz.conf": project})
    assert code == 0, log
    # Caddy may merge both sites into one route; what comes first in the
    # first route for the host answers.
    first = json.dumps(_routes_for(adapted, "auth.example.com")[0][1])
    gate, other = first.find("boxmunge-gate"), first.find("not the gate")
    assert gate >= 0 or other >= 0, first
    assert (other >= 0 and (gate < 0 or other < gate)) == (RESERVED_FORMS[address] == "first"), first
    # The guard refuses every form: test_caddy_site_guard_real.py.
