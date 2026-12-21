# SPDX-License-Identifier: Apache-2.0
"""Source helper boundaries reject paths and daemon responses they cannot use."""
import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from boxmunge import compose_guard, platform_names, plugin_source
from tests.integration.userns import test_plugin_runtime_image as runtime_test

IMAGE = 'sha256:' + 'a' * 64


def test_retention_helper_uses_canonical_name_and_confined_create():
    calls = []
    compose_guard.create_plugin_retention_checked('dashboard', IMAGE, runner=lambda argv, **kw: calls.append(argv))
    [argv] = calls
    assert argv[:2] == ['docker', 'create']
    assert argv[argv.index('--name') + 1] == platform_names.plugin_retention_name('dashboard', IMAGE)
    assert argv[argv.index('--network') + 1] == 'none'
    assert '--read-only' in argv and '--mount' not in argv and '--volume' not in argv
    assert argv[argv.index('--entrypoint') + 1] == '/bin/false'
    assert argv[-1] == IMAGE


@pytest.mark.parametrize('name,image', [('bad/name', IMAGE), ('dashboard', 'nginx:latest'),
                                        ('dashboard', 'sha256:bad')])
def test_retention_helper_refuses_invalid_identity_before_docker(name, image):
    with pytest.raises(ValueError):
        compose_guard.create_plugin_retention_checked(name, image, runner=lambda *a, **kw: pytest.fail('Docker reached'))


@pytest.mark.parametrize('answer', [FileNotFoundError(), PermissionError(), subprocess.TimeoutExpired('docker', 15),
                                   SimpleNamespace(returncode=1, stdout=''),
                                   SimpleNamespace(returncode=0, stdout='not json'),
                                   SimpleNamespace(returncode=0, stdout='null'),
                                   SimpleNamespace(returncode=0, stdout='{}'),
                                   SimpleNamespace(returncode=0, stdout=json.dumps({'ServerErrors': ['daemon unavailable']}))])
def test_runtime_store_probe_skips_unavailable_daemon(monkeypatch, answer):
    def run(*a, **kw):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(runtime_test.subprocess, 'run', run)
    with pytest.raises(pytest.skip.Exception, match='Docker.*unavailable'):
        runtime_test.require_docker_store('classic')


@pytest.mark.parametrize('actual', ['classic', 'containerd'])
def test_runtime_store_probe_requires_matching_store(monkeypatch, actual):
    info = {'ServerVersion': 'test', 'DriverStatus': [['driver-type', 'io.containerd.snapshotter.v1']] if actual == 'containerd' else []}
    monkeypatch.setattr(runtime_test.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps(info)))
    runtime_test.require_docker_store(actual)
    with pytest.raises(pytest.skip.Exception, match='image store unavailable'):
        runtime_test.require_docker_store('containerd' if actual == 'classic' else 'classic')


def test_dockerfile_check_refuses_fifo_without_blocking(tmp_path, monkeypatch):
    dockerfile = tmp_path / 'Dockerfile'
    os.mkfifo(dockerfile)
    real_open = plugin_source.os.open
    def guarded_open(path, flags, *a, **kw):
        if str(path) == 'Dockerfile':
            assert flags & os.O_NONBLOCK, 'FIFO open would block'
        return real_open(path, flags, *a, **kw)
    monkeypatch.setattr(plugin_source.os, 'open', guarded_open)
    with pytest.raises(ValueError, match='regular file'):
        plugin_source.check_dockerfile(tmp_path, 'Dockerfile')


@pytest.mark.parametrize('kind', ['symlink', 'fifo'])
def test_runtime_archive_refuses_special_layer(tmp_path, monkeypatch, kind):
    import tarfile
    from boxmunge import build_local_images, docker_run, plugin_artifact
    digest = 'b' * 64
    def export(image, layout):
        blobs = layout / 'blobs' / 'sha256'
        blobs.mkdir(parents=True)
        (blobs / ('c' * 64)).write_text(json.dumps({'config': {'digest': IMAGE}, 'layers': [{'digest': 'sha256:' + digest}]}))
        (blobs / IMAGE[7:]).write_text(json.dumps({'config': {}}))
        layer = blobs / digest
        if kind == 'symlink':
            (tmp_path / 'outside').write_text('outside')
            layer.symlink_to(tmp_path / 'outside')
        else:
            os.mkfifo(layer)
        return 'oci-layout://unused@sha256:' + 'c' * 64
    monkeypatch.setattr(build_local_images, 'export', export)
    monkeypatch.setattr(docker_run, 'run', lambda *a, **kw: pytest.fail('special layer reached Docker'))
    resources = SimpleNamespace(tags=set(), images=set())
    # Capture metadata too: a symlink or FIFO must not be repacked as a layer.
    with pytest.raises(OSError):
        plugin_artifact._load_runtime_image(IMAGE, tmp_path, 'temporary:tag', resources)
    with tarfile.open(tmp_path / 'runtime.tar') as archive:
        assert not any(m.name.startswith('layers/') for m in archive.getmembers())
