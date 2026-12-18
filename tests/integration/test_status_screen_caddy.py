# SPDX-License-Identifier: Apache-2.0
"""Real Caddy forwards canonical methods/URIs and strips client mode spoofs."""
import subprocess
import uuid
from pathlib import Path

import pytest

from boxmunge.ui_caddy import GATE_UPSTREAM, generate, plugin_upstream
from tests.integration.conftest import skip_no_docker
from tests.integration.test_gate_container import BASE, CADDY

pytestmark = [pytest.mark.integration, skip_no_docker]


def docker(*args):
    result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout+result.stderr
    return result.stdout


def test_real_caddy_original_headers_and_spoof_refusal(tmp_path):
    token = 'a'*64
    prefix = 'bm-status-'+uuid.uuid4().hex[:12]
    network, sidecar, proxy = prefix+'-net', prefix+'-stub', prefix+'-caddy'
    config = generate('auth.example.com', {'ui.example.com': 'dashboard'}, token, {})
    config = config[config.index('ui.example.com {'):]
    config = config.replace('ui.example.com {', 'http://ui.example.com:8080 {', 1)
    config = config.replace(GATE_UPSTREAM.replace(':8000', ':8001'), sidecar+':8001')
    config = config.replace(GATE_UPSTREAM, sidecar+':8001').replace(plugin_upstream('dashboard'), sidecar+':8002')
    config = '{\n    auto_https off\n    admin off\n}\n'+config
    (tmp_path / 'Caddyfile').write_text(config)
    (tmp_path / 'stub.py').write_text('''import json, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from gate.app import Gate
seen = []
gate = Gate({'auth_host':'auth.example.com','hosts':{'ui.example.com':'dashboard'}},
    lambda op,p: {'layout':'office','project':None,'plugin':'dashboard'}, b'g'*32, 'a'*64)
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.server.server_port == 8001:
            seen.append({name: self.headers.get_all(name, []) for name in
                ('X-Forwarded-Uri','X-Forwarded-Method','X-Boxmunge-Wall')})
            status, headers, body = gate.handle('GET', self.path, self.headers, b'')
        else:
            status, headers, body = 200, {}, json.dumps({'gate':seen[-1],
                'mode':self.headers.get_all('X-Boxmunge-Wall', []),
                'proof':self.headers.get('X-Boxmunge-Session-Proof'),
                'renewal':self.headers.get('X-Boxmunge-Wall-Cookie'),
                'cookie':self.headers.get('Cookie')}).encode()
        self.send_response(status)
        for key,value in headers.items(): self.send_header(key,value)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*args): pass
for port in (8001,8002):
    server = ThreadingHTTPServer(('0.0.0.0',port),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
threading.Event().wait()
''')
    script = '''import http.client, json, time
from gate.security import WALL_MAX_AGE, WALL_REFRESH, wall_cookie
# A signed cookie with less than thirty days left must renew through Caddy.
screen = wall_cookie(b'g'*32, 'ui.example.com', 's'*43,
    now=int(time.time())-WALL_MAX_AGE+WALL_REFRESH-60).split(';',1)[0]
for attempt in range(100):
    try:
        c = http.client.HTTPConnection('PROXY',8080,timeout=2)
        c.putrequest('GET','/wall/main.js',skip_host=True)
        c.putheader('Host','ui.example.com')
        c.putheader('Cookie',screen+'; unrelated=must-not-reach-plugin')
        c.putheader('X-Boxmunge-Wall','spoofed')
        c.putheader('X-Boxmunge-Wall-Cookie','spoofed=1')
        c.putheader('X-Forwarded-Uri','/api/actions')
        c.putheader('X-Forwarded-Method','POST')
        c.putheader('X-Forwarded-Method','DELETE')
        c.endheaders()
        r = c.getresponse()
        if r.status == 502: raise OSError('upstream starting')
        assert r.status == 200, (r.status,r.read())
        cookies = r.getheaders()
        renewed = [v for k,v in cookies if k.lower() == 'set-cookie']
        assert len(renewed) == 1 and 'Max-Age=34560000' in renewed[0], cookies
        assert 'spoofed' not in renewed[0], cookies
        assert renewed[0].split(';',1)[0] != screen, cookies
        assert renewed[0].startswith('__Host-boxmunge-wall='+'s'*43+'.'), cookies
        assert int(renewed[0].split(';',1)[0].split('.')[1]) > time.time()+WALL_MAX_AGE-60, cookies
        doc = json.loads(r.read())
        break
    except OSError:
        if attempt == 99: raise
        time.sleep(.05)
assert doc['gate']['X-Forwarded-Uri'] == ['/wall/main.js'], doc
assert doc['gate']['X-Forwarded-Method'] == ['GET'], doc
assert doc['gate']['X-Boxmunge-Wall'] == [], doc
assert doc['mode'] == [] and doc['proof'] is None and doc['cookie'] is None, doc
assert doc['renewal'] is None, doc
for method,path in [('GET','/api/actions'),('POST','/wall/main.js'),('GET','/wall/%6dain.js')]:
    c = http.client.HTTPConnection('PROXY',8080,timeout=2)
    c.request(method,path,headers={'Host':'ui.example.com','Cookie':screen,
        'X-Forwarded-Uri':'/wall/main.js','X-Forwarded-Method':'GET','X-Boxmunge-Wall':'spoofed'})
    r = c.getresponse()
    assert r.status == 403, (method,path,r.status,r.read())
print('status screen Caddy headers passed')
'''.replace('PROXY', proxy)
    try:
        docker('network', 'create', '--internal', network)
        docker('run', '-d', '--name', sidecar, '--network', network,
               '-v', f'{Path.cwd() / "gate"}:/app/gate:ro', '-v', f'{tmp_path}:/test:ro',
               '-w', '/app', '-e', 'PYTHONPATH=/app', BASE, 'python', '/test/stub.py')
        docker('run', '-d', '--name', proxy, '--network', network,
               '-v', f'{tmp_path / "Caddyfile"}:/etc/caddy/Caddyfile:ro', CADDY)
        assert 'status screen Caddy headers passed' in docker('exec', sidecar, 'python', '-c', script)
    finally:
        subprocess.run(['docker', 'rm', '-f', proxy, sidecar], capture_output=True, timeout=30)
        subprocess.run(['docker', 'network', 'rm', network], capture_output=True, timeout=30)
