# SPDX-License-Identifier: Apache-2.0
"""Repack a tiny source image on each Docker image store without executing it."""
import json
import subprocess
import uuid

import pytest

from boxmunge.plugin_artifact import runtime_image
from tests.integration.userns.conftest import DIND

# Runs in the privileged Docker-in-Docker job, in its own pytest run after the
# sharded userns tests (run-in-dind.sh, marker dind_store), on the containerd-store
# daemon and both overlay2 (classic store) daemons, so each store is exercised for
# real without sharing a daemon session with the migration tests.
pytestmark = [pytest.mark.integration, pytest.mark.dind_store, DIND]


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


@pytest.mark.parametrize('store', ['classic', 'containerd'])
def test_source_install_failure_after_load_cleans_resources(tmp_path, monkeypatch, store):
    from contextlib import contextmanager
    import copy
    import os
    import yaml

    from boxmunge import plugin_source, project_builder
    from boxmunge.paths import BoxPaths
    from boxmunge.plugin_lifecycle import PluginManager
    from boxmunge.plugin_store import PluginStore
    from tests.test_plugin_lifecycle import Backend
    from tests.test_plugin_source import MANIFEST
    from tests.userns_helpers import ready_box

    require_docker_store(store)
    name = 'loadfail' + uuid.uuid4().hex[:12]
    paths = BoxPaths(root=tmp_path / 'box')
    for directory in (paths.config, paths.logs, paths.upgrade_root):
        directory.mkdir(parents=True, exist_ok=True)
    paths.upgrade_root.chmod(0o700)  # the upgrade journal refuses any other mode
    ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    tree = tmp_path / 'source'
    tree.mkdir()
    manifest = copy.deepcopy(MANIFEST)
    manifest['project'] = manifest['plugin']['name'] = name
    (tree / 'manifest.yml').write_text(yaml.safe_dump(manifest))
    (tree / 'sentinel').write_text(name)
    (tree / 'Dockerfile').write_text(
        'FROM scratch\nCOPY sentinel /sentinel\nVOLUME /surprise\nENTRYPOINT ["/sentinel"]\n')
    # Use the matrix daemon's builder; fetch and host setup stay local to this test.
    @contextmanager
    def session(*args, **kwargs):
        yield 'default'
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(plugin_source, 'STAGING_ROOT', tmp_path)
    # The matrix container has no deploy account; the fetch is local to this test, so the
    # staging directory is handed to the current user.
    import pwd
    monkeypatch.setattr(plugin_source, 'deploy_account', lambda: pwd.getpwuid(os.getuid()))
    monkeypatch.setattr(plugin_source, '_fetch', lambda *a: (tree, 'bundle.tar.gz', '', 'b' * 64))
    monkeypatch.setattr(plugin_source, '_pinned_contexts', lambda *a: ([], {}))
    loaded, temporary_tags = [], []
    normalize = plugin_source.runtime_image
    def runtime(*args, **kwargs):
        image = normalize(*args, **kwargs)
        loaded.append(image)
        temporary_tags.extend(kwargs['resources'].tags)
        return image
    monkeypatch.setattr(plugin_source, 'runtime_image', runtime)
    def docker(*args):
        return subprocess.run(['docker', *args], capture_output=True, text=True,
                              check=True, timeout=120).stdout.strip()
    backend = Backend()
    def fail_preflight(host):
        assert loaded  # docker image load and retention creation have completed.
        assert docker('ps', '-a', '--filter', f'name=boxmunge-plugin-keep-{name}-', '--quiet')
        raise ValueError('injected failure after load')
    backend.preflight = fail_preflight
    manager = PluginManager(paths, backend, store=PluginStore(paths, owner=os.getuid()))
    try:
        with pytest.raises(ValueError, match='injected failure after load'):
            manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
        assert loaded and temporary_tags
        assert not manager.store.entries()
        assert not docker('image', 'ls', '-a', '--filter', f'label=boxmunge.plugin={name}', '--quiet')
        assert not docker('image', 'ls', '-a', '--filter', f'reference=boxmunge-plugin/{name}:*', '--quiet')
        assert not docker('ps', '-a', '--filter', f'name=boxmunge-plugin-keep-{name}-', '--quiet')
        images = docker('image', 'ls', '-a', '--no-trunc', '--quiet').splitlines()
        assert all(image not in images for image in loaded)
        for tag in temporary_tags:
            assert not docker('image', 'ls', '-a', '--filter', f'reference={tag}', '--quiet')
    finally:
        # Keep a failing assertion from leaving resources on the shared matrix daemon.
        containers = docker('ps', '-a', '--filter', f'name=boxmunge-plugin-keep-{name}-', '--quiet').split()
        if containers:
            docker('rm', '-fv', *containers)
        images = docker('image', 'ls', '-a', '--filter', f'label=boxmunge.plugin={name}', '--quiet').split()
        if images:
            docker('image', 'rm', '-f', *images)
