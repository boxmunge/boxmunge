# SPDX-License-Identifier: Apache-2.0
"""Repack a tiny source image on each Docker image store without executing it."""
import json
import subprocess
import uuid

import pytest

from boxmunge.plugin_artifact import runtime_image
from tests.integration.userns.conftest import USERNS_DIND

# Runs in the privileged Docker-in-Docker matrix: the containerd-store daemon and
# both overlay2 (classic store) daemons, so each store is exercised for real.
pytestmark = USERNS_DIND


def require_docker_store(store):
    try:
        info = subprocess.run(['docker', 'info', '--format', '{{json .}}'],
                              capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as exc:
        pytest.skip(f'Docker unavailable: {type(exc).__name__}')
    if info.returncode:
        pytest.skip('Docker daemon unavailable')
    try:
        server = json.loads(info.stdout)
    except (ValueError, TypeError):
        pytest.skip('Docker daemon unavailable: info did not return server JSON')
    if not isinstance(server, dict) or server.get('ServerErrors') or not server.get('ServerVersion'):
        pytest.skip('Docker daemon unavailable: info did not return a healthy server')
    status = server.get('DriverStatus') or []
    actual = 'containerd' if any('io.containerd.snapshotter.v1' in str(row) for row in status) else 'classic'
    if actual != store:
        pytest.skip(f'{store} image store unavailable; daemon uses {actual}')


@pytest.mark.parametrize('store', ['classic', 'containerd'])
def test_runtime_image_repack_on_docker_store(tmp_path, store):
    require_docker_store(store)
    tag = 'boxmunge-plugin-runtime-test:' + uuid.uuid4().hex
    container = 'boxmunge-plugin-runtime-test-' + uuid.uuid4().hex
    def docker(*args):
        return subprocess.run(['docker', *args], capture_output=True, text=True, check=True, timeout=120).stdout.strip()
    (tmp_path / 'sentinel').write_text('unchanged filesystem\n')
    (tmp_path / 'Dockerfile').write_text('FROM scratch\nCOPY sentinel /sentinel\nVOLUME /surprise\nUSER 1234\nENTRYPOINT ["/sentinel"]\n')
    loaded = None
    try:
        docker('build', '--network=none', '-t', tag, str(tmp_path))
        original = json.loads(docker('image', 'inspect', tag))[0]
        loaded = runtime_image(original['Id'], tmp_path / 'runtime')
        normalized = json.loads(docker('image', 'inspect', loaded))[0]
        assert normalized['Id'] == loaded
        assert not normalized['Config'].get('Volumes')
        assert normalized['RootFS'] == original['RootFS']
        assert normalized['Config']['Entrypoint'] == ['/sentinel']
        docker('create', '--name', container, '--network=none', loaded)
        mounts = json.loads(docker('container', 'inspect', container))[0]['Mounts']
        assert mounts == []
        docker('cp', container + ':/sentinel', str(tmp_path / 'copied'))
        assert (tmp_path / 'copied').read_text() == 'unchanged filesystem\n'
    finally:
        subprocess.run(['docker', 'rm', '-fv', container], capture_output=True)
        for image in (loaded, tag):
            if image:
                subprocess.run(['docker', 'image', 'rm', '-f', image], capture_output=True)
