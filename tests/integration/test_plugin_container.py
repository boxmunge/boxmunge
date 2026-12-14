# SPDX-License-Identifier: Apache-2.0
"""Build the actual starters and check their constrained installed listener."""
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
BASE = "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"


def docker(*args, timeout=90):
    result = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


@pytest.mark.parametrize("plugin", ["dashboard-starter", "badge"])
def test_starter_images_have_no_fixture_controls_or_host_access(plugin):
    image = "boxmunge.invalid/plugin:qualification-" + uuid.uuid4().hex[:12]
    container = "bm-ui-" + uuid.uuid4().hex[:12]
    try:
        docker("build", "-q", "-t", image, "-f", f"plugins/{plugin}/Dockerfile", str(Path.cwd()), timeout=120)
        docker("run", "-d", "--name", container, "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--pids-limit", "64", "--memory", "128m", "--user", "62001:62001",
            "-e", "BOXMUNGE_API_SOCKET=/run/boxmunge/api.sock", "-e", "BOXMUNGE_UI_HOST=ui.example.com", image)
        script = '''import json, os, time, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(path, method='GET', origin=None):
    headers={'Host':'ui.example.com'}
    if origin: headers['Origin']=origin
    req=urllib.request.Request('http://127.0.0.1:8000'+path, data=b'{}' if method=='POST' else None, method=method, headers=headers)
    try: return opener.open(req, timeout=1)
    except urllib.error.HTTPError as e: return e
for attempt in range(40):
    try:
        response=request('/')
        break
    except OSError:
        if attempt==39: raise
        time.sleep(.05)
assert response.status==200
assert b'<title>' in response.read()
assert "script-src 'self'" in response.headers['Content-Security-Policy']
assert request('/fixture-approve/01JAAAAAAAAAAAAAAAAAAAAAAA').status==400
assert request('/api/fixture-confirm', 'POST', 'https://evil.example').status==403
assert request('/fixture-approve.js').status==400
assert os.getuid()==62001
for name in ('/var/run/docker.sock','/config/passkeys.json','/run/boxmunge/apps'):
    assert not os.path.exists(name)
try: open('/app/planted','w')
except OSError: pass
else: raise AssertionError('root filesystem is writable')
assert os.path.isfile('/boxmunge/manifest.yml')
print('plugin confinement passed')
'''
        try:
            assert "plugin confinement passed" in docker("exec", container, "python", "-c", script)
        except AssertionError as exc:
            raise AssertionError(docker("logs", container)) from exc
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", container], capture_output=True, timeout=15)
        subprocess.run(["docker", "image", "rm", image], capture_output=True, timeout=15)
