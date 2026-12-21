# SPDX-License-Identifier: Apache-2.0
"""M1: real userns mapping and socket recreation in a disposable daemon.

The outer daemon is never reconfigured. The privileged DinD container has
no host mounts or host Docker socket, and is removed with its anonymous
image-store volume in finally. Only this one qualification file is run.
"""
import json
import subprocess
import uuid
from pathlib import Path

import pytest

from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
DIND = "docker:28.5.2-dind@sha256:2a232a42256f70d78e3cc5d2b5d6b3276710a0de0596c145f627ecfae90282ac"
APP_IMAGE = "python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e"


def docker(*args, input=None, timeout=60):
    result = subprocess.run(["docker", *args], input=input, capture_output=True, text=True, timeout=timeout)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


QUALIFY = r'''
import json, os, shutil, socket, stat, subprocess, time, uuid
from pathlib import Path
from boxmunge.app_socket import connect
image = IMAGE_PLACEHOLDER
def docker(*args):
    p = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stdout + p.stderr
    return p.stdout
docker('pull', '--quiet', image)
directory = '/qualification/admin'
os.makedirs('/qualification', mode=0o755, exist_ok=True)
# Inspect the actual kernel map, not daemon configuration or an arithmetic mock.
mapping = docker('run', '--rm', '--network', 'none', image, 'cat', '/proc/self/uid_map')
rows = [tuple(map(int, line.split())) for line in mapping.splitlines()]
assert len(rows) == 1 and rows[0][0] == 0 and rows[0][1] > 0 and rows[0][2] >= 65536, rows
offset = rows[0][1]
owner = offset + 1000
def provision():
    os.mkdir(directory, 0o700)
    os.chown(directory, owner, owner)
provision()
server = r"""
import json, os, socket, stat
path = '/admin/app.sock'
if os.path.lexists(path):
    assert stat.S_ISSOCK(os.lstat(path).st_mode)
    os.unlink(path)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.bind(path); os.chmod(path, 0o600); sock.listen(4)
while True:
    peer, _ = sock.accept()
    with peer:
        peer.recv(1024)
        peer.sendall(json.dumps({'uid': os.getuid(), 'gid': os.getgid(),
            'map': open('/proc/self/uid_map').read(), 'generation': os.environ['GENERATION']}).encode())
"""
name = 'app-' + uuid.uuid4().hex[:8]
def start(generation):
    docker('run', '-d', '--name', name, '--network', 'none', '--read-only', '--cap-drop', 'ALL',
        '--security-opt', 'no-new-privileges:true', '--user', '1000:1000', '--pids-limit', '32',
        '--memory', '64m', '--env', 'GENERATION=' + generation,
        '--mount', 'type=bind,src=' + directory + ',dst=/admin', image, 'python', '-c', server)
def request():
    deadline = time.monotonic() + 5
    while True:
        try:
            with connect(Path(directory) / 'app.sock', uid=owner, gid=owner, timeout=1) as sock:
                sock.sendall(b'probe')
                return json.loads(sock.recv(4096))
        except OSError:
            if time.monotonic() >= deadline: raise
            time.sleep(.05)
start('first')
assert request()['generation'] == 'first'
assert os.stat(directory).st_uid == owner and stat.S_IMODE(os.stat(directory).st_mode) == 0o700
assert os.stat(directory + '/app.sock').st_uid == owner
assert request()['uid'] == request()['gid'] == 1000
# Even when handed the directory for a negative probe, another mapped user is denied.
probe = "import socket; s=socket.socket(socket.AF_UNIX); s.connect('/admin/app.sock')"
denied = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
    '--user', '1001:1001', '--mount', 'type=bind,src=' + directory + ',dst=/admin',
    image, 'python', '-c', probe], capture_output=True, text=True, timeout=15)
assert denied.returncode != 0 and 'PermissionError' in denied.stderr, denied.stderr
# Another project has only its own directory, even when its app uses UID 1000 too.
other = '/qualification/other'; os.mkdir(other, 0o700); os.chown(other, owner, owner)
isolated = subprocess.run(['docker', 'run', '--rm', '--network', 'none', '--cap-drop', 'ALL',
    '--user', '1000:1000', '--mount', 'type=bind,src=' + other + ',dst=/admin',
    image, 'python', '-c', probe], capture_output=True, text=True, timeout=15)
assert isolated.returncode != 0 and 'FileNotFoundError' in isolated.stderr, isolated.stderr
# A link to another host socket, and a hard-linked socket, must fail before sending.
os.symlink('/var/run/docker.sock', directory + '/planted.sock')
try: connect(Path(directory) / 'planted.sock', uid=owner, gid=owner, timeout=1)
except OSError: pass
else: raise AssertionError('followed a planted socket symlink')
os.unlink(directory + '/planted.sock')
os.link(directory + '/app.sock', directory + '/linked.sock')
try: connect(Path(directory) / 'app.sock', uid=owner, gid=owner, timeout=1)
except OSError: pass
else: raise AssertionError('accepted a hard-linked socket')
os.unlink(directory + '/linked.sock')
# Recreate the service over its old socket, then recreate the host directory itself.
docker('rm', '-f', name); start('second')
assert request()['generation'] == 'second'
docker('rm', '-f', name); shutil.rmtree(directory); provision(); start('third')
assert request()['generation'] == 'third'
assert os.stat(directory + '/app.sock').st_uid == owner
docker('rm', '-f', name)
print(json.dumps({'qualified': True, 'uid_map': rows, 'socket_owner': owner,
    'recreated_service': True, 'recreated_directory': True, 'unrelated_user_denied': True,
    'unrelated_project_denied': True}))
'''


def test_userns_socket_ownership_recreation_and_isolation():
    name = "bm-admin-qualification-" + uuid.uuid4().hex[:12]
    before = docker("info", "--format", "{{json .SecurityOptions}}")
    try:
        docker("run", "-d", "--privileged", "--name", name, "--cpus", "2", "--memory", "1g",
            "--pids-limit", "512", "--env", "DOCKER_TLS_CERTDIR=", DIND,
            "dockerd", "--host=unix:///var/run/docker.sock", "--userns-remap=default",
            "--storage-driver=vfs", "--iptables=false", "--bridge=none")
        docker("exec", name, "sh", "-c",
            "i=0; until docker info >/dev/null 2>&1; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep .2; done", timeout=30)
        # Ephemeral integration runner only, as in the existing DinD runner.
        docker("exec", name, "apk", "add", "--no-cache", "python3", timeout=60)
        docker("exec", name, "mkdir", "-p", "/qualification-code/boxmunge")
        for filename in ("__init__.py", "paths.py", "fs_walk.py", "app_socket.py"):
            source = Path("src/boxmunge") / filename
            docker("cp", str(source), name + ":/qualification-code/boxmunge/" + filename)
        script = QUALIFY.replace("IMAGE_PLACEHOLDER", repr(APP_IMAGE))
        result = json.loads(docker("exec", "-i", "--env", "PYTHONPATH=/qualification-code", name, "python3", "-", input=script, timeout=120).splitlines()[-1])
        assert result["qualified"] and result["recreated_directory"] and result["unrelated_project_denied"]
        print(json.dumps(result, sort_keys=True))
    finally:
        cleanup = subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, text=True, timeout=30)
        assert cleanup.returncode == 0, cleanup.stderr
        assert docker("info", "--format", "{{json .SecurityOptions}}") == before
