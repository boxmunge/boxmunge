# SPDX-License-Identifier: Apache-2.0
import hashlib
import io
import json
import subprocess
import tarfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge import build_local_images as local, docker_run, project_builder as builders
from boxmunge.docker_run import DockerError


def done(out='', rc=0, err=''):
    return subprocess.CompletedProcess([], rc, out, err)


@pytest.mark.parametrize('state', ['missing', 'stopped', 'running', 'error', 'wrong-driver'])
def test_builder_lifecycle_uses_only_its_project(monkeypatch, capsys, state):
    calls = []
    def run(cmd, **kwargs):
        calls.append(cmd)
        if len(calls) == 1:
            if state == 'missing':
                return done(rc=1, err='ERROR: no builder found')
            driver = 'docker' if state == 'wrong-driver' else 'docker-container'
            return done(f'Driver: {driver}\nStatus: {state}\n')
        return done()
    monkeypatch.setattr(builders, 'run', run)
    assert builders.ensure('shop') == 'boxmunge-shop'
    assert all('other' not in part for cmd in calls for part in cmd)
    create = [cmd for cmd in calls if cmd[2] == 'create']
    assert bool(create) == (state in ('missing', 'error', 'wrong-driver'))
    if create:
        assert 'docker-container' in create[0]
        assert f'image={builders.BUILDKIT_IMAGE}' in create[0]
        assert 'project builder' in capsys.readouterr().out
    assert '--bootstrap' in calls[-1]


def test_inspection_failure_is_not_treated_as_missing(monkeypatch):
    monkeypatch.setattr(builders, 'run', lambda *a, **k: done(rc=1, err='permission denied'))
    with pytest.raises(DockerError, match='Cannot inspect'):
        builders.ensure('shop')


def test_bootstrap_failure_recreates_once(monkeypatch):
    calls = []
    def run(cmd, **kwargs):
        calls.append(cmd)
        if len(calls) == 1:
            return done('Driver: docker-container\nStatus: running\n')
        if len(calls) == 2:
            raise DockerError('worker unavailable')
        return done()
    monkeypatch.setattr(builders, 'run', run)
    assert builders.ensure('shop') == 'boxmunge-shop'
    assert [cmd[2] for cmd in calls] == ['inspect', 'inspect', 'rm', 'create', 'inspect']


def test_remove_only_the_named_builder(monkeypatch):
    calls = []
    monkeypatch.setattr(builders, 'run', lambda cmd, **k: calls.append(cmd) or done())
    builders.remove('shop')
    assert calls[-1] == ['docker', 'buildx', 'rm', '--force', 'boxmunge-shop']


def test_builder_environment_is_explicit_and_does_not_inherit(monkeypatch):
    monkeypatch.setenv('BUILDX_BUILDER', 'unrelated')
    assert 'BUILDX_BUILDER' not in docker_run.docker_env()
    assert docker_run.docker_env(builder='boxmunge-shop') == {
        **docker_run.DOCKER_ENV, 'BUILDX_BUILDER': 'boxmunge-shop'}


def _archive(monkeypatch, *, config_link=False, wrong_config=False):
    config = b'{"rootfs":{"type":"layers","diff_ids":[]}}'
    digest = hashlib.sha256(config).hexdigest()
    monkeypatch.setattr(local, 'local_image', lambda _: SimpleNamespace(image_id='sha256:' + digest))
    def run(cmd, **kwargs):
        archive = Path(cmd[cmd.index('--output') + 1])
        with tarfile.open(archive, 'w') as tar:
            for name, data in [('manifest.json', json.dumps([{'Config': 'config.json', 'Layers': ['layer.tar']}]).encode()),
                               ('config.json', b'wrong' if wrong_config else config), ('layer.tar', b'layer')]:
                member = tarfile.TarInfo(name)
                member.size = len(data)
                if config_link and name == 'config.json':
                    member.type, member.linkname = tarfile.SYMTYPE, '/etc/passwd'
                tar.addfile(member, io.BytesIO(data))
        return done()
    monkeypatch.setattr(local, 'run', run)


def test_local_image_export_is_content_addressed_and_private(monkeypatch, tmp_path):
    _archive(monkeypatch)
    root = tmp_path / 'image'
    context = local.export('local/base', root)
    assert context.startswith(f'oci-layout://{root}@sha256:')
    assert root.stat().st_mode & 0o077 == 0
    assert not (root / 'export.tar').exists()
    index = json.loads((root / 'index.json').read_bytes())
    digest = index['manifests'][0]['digest'].split(':')[1]
    body = (root / 'blobs/sha256' / digest).read_bytes()
    assert hashlib.sha256(body).hexdigest() == digest


@pytest.mark.parametrize('option', ['config_link', 'wrong_config'])
def test_local_image_export_refuses_invalid_members(monkeypatch, tmp_path, option):
    _archive(monkeypatch, **{option: True})
    with pytest.raises(DockerError):
        local.export('local/base', tmp_path / 'image')


def test_builder_variable_cannot_change_the_compose_model(monkeypatch, tmp_path):
    monkeypatch.setattr(local, 'run', lambda *a, **kw: done(json.dumps({'name': 'changed' if kw.get('builder') else 'shop'})))
    target = SimpleNamespace(command=lambda: ['docker', 'compose'], compose=SimpleNamespace(cwd=tmp_path))
    with pytest.raises(DockerError, match='model changes'):
        with local.compose_contexts(target, pull=False, builder='boxmunge-shop'):
            pytest.fail('changed model reached the build')


@pytest.mark.parametrize('capture', [True, False])
def test_build_subprocess_receives_the_selected_builder(monkeypatch, capture):
    from unittest.mock import MagicMock
    calls = []
    if capture:
        def spawn(cmd, **kwargs):
            calls.append(kwargs)
            return done()
        monkeypatch.setattr(docker_run.subprocess, 'run', spawn)
    else:
        def spawn(cmd, **kwargs):
            calls.append(kwargs)
            return MagicMock(returncode=0, stderr=iter(()))
        monkeypatch.setattr(docker_run.subprocess, 'Popen', spawn)
    docker_run.run(['docker', 'buildx', 'build'], capture=capture, builder='boxmunge-shop')
    assert calls[0]['env'] == {**docker_run.DOCKER_ENV, 'BUILDX_BUILDER': 'boxmunge-shop'}


def test_project_deletion_removes_its_builder(monkeypatch, paths):
    from boxmunge.commands import project_delete_cmd as deletion
    removed = []
    monkeypatch.setattr(deletion, '_staging_down', lambda *a: None)
    monkeypatch.setattr(deletion, 'remove_built_images', lambda *a: None)
    monkeypatch.setattr(builders, 'remove', removed.append)
    assert deletion._teardown('shop', paths) == []
    assert removed == ['shop']


def test_pinned_missing_base_is_pulled_without_moving_tags(monkeypatch, tmp_path):
    calls, present = [], set()
    digest = 'alpine@sha256:' + 'a' * 64
    model = {'services': {'web': {'build': {'dockerfile_inline': 'FROM base',
        'additional_contexts': {'base': 'docker-image://' + digest}}}}}
    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'pull':
            present.add(cmd[2])
            return done()
        return done(json.dumps(model))
    monkeypatch.setattr(local, 'run', run)
    monkeypatch.setattr(local, 'local_image', lambda ref: object() if ref in present else None)
    monkeypatch.setattr(local, 'export', lambda ref, root: 'oci-layout:///private-image')
    target = SimpleNamespace(command=lambda: ['docker', 'compose'],
        compose=SimpleNamespace(cwd=tmp_path, project_directory=None))
    with local.compose_contexts(target, pull=True, builder='boxmunge-shop') as command:
        assert command[-2] == '-f'
        import yaml
        override = yaml.safe_load(Path(command[-1]).read_text())
        assert override['services']['web']['build']['additional_contexts']['base'] == 'oci-layout:///private-image'
    assert [cmd for cmd in calls if cmd[1] == 'pull'] == [['docker', 'pull', digest]]


@pytest.mark.parametrize('fails', [False, True])
def test_a_build_session_stops_its_builder_afterwards(monkeypatch, fails):
    calls = []
    monkeypatch.setattr(builders, 'ensure', lambda project: f'boxmunge-{project}')
    monkeypatch.setattr(builders, 'run', lambda cmd, **k: calls.append(cmd) or done())
    with pytest.raises(DockerError) if fails else nullcontext():
        with builders.session('shop') as name:
            assert name == 'boxmunge-shop' and calls == []
            if fails:
                raise DockerError('build failed')
    assert calls == [['docker', 'buildx', 'stop', 'boxmunge-shop']]


def test_a_failed_stop_is_reported_without_failing_the_build(monkeypatch, capsys):
    monkeypatch.setattr(builders, 'ensure', lambda project: f'boxmunge-{project}')
    monkeypatch.setattr(builders, 'run', lambda cmd, **k: done(rc=1, err='daemon busy'))
    with builders.session('shop'):
        pass
    out = capsys.readouterr().out
    assert 'still running' in out and 'docker buildx stop boxmunge-shop' in out


def _blob(data: bytes) -> tuple[str, bytes]:
    return 'sha256:' + hashlib.sha256(data).hexdigest(), data


def _store_archive(monkeypatch, *, tamper=None, other_config=False):
    """A containerd-store export: the image ID names an index, not the config."""
    config = _blob(b'{"rootfs":{"type":"layers","diff_ids":[]}}')
    layer = _blob(b'layer-bytes')
    attest_config = _blob(b'{"attestation":true}')
    manifest = _blob(json.dumps({'mediaType': 'application/vnd.oci.image.manifest.v1+json',
        'config': {'digest': config[0]}, 'layers': [{'mediaType': 'application/vnd.oci.image.layer.v1.tar+gzip',
                                                   'digest': layer[0], 'size': len(layer[1])}]}).encode())
    attest = _blob(json.dumps({'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                               'config': {'digest': attest_config[0]}, 'layers': []}).encode())
    absent = 'sha256:' + 'e' * 64  # another platform, not exported
    index = _blob(json.dumps({'mediaType': 'application/vnd.oci.image.index.v1+json', 'manifests': [
        {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': d,
         **({'annotations': {'vnd.docker.reference.type': 'attestation-manifest'}} if d == attest[0] else {})}
        for d in (manifest[0], attest[0], absent)]}).encode())
    monkeypatch.setattr(local, 'local_image', lambda _: SimpleNamespace(image_id=index[0]))
    exported_config = attest_config if other_config else config
    members = {f'blobs/sha256/{d.split(":")[1]}': data for d, data in (config, layer, attest_config, manifest, attest, index)}
    if tamper:
        members[f'blobs/sha256/{tamper(locals()).split(":")[1]}'] = b'tampered'
    members['manifest.json'] = json.dumps([{'Config': f'blobs/sha256/{exported_config[0].split(":")[1]}',
                                            'Layers': [f'blobs/sha256/{layer[0].split(":")[1]}']}]).encode()
    def run(cmd, **kwargs):
        with tarfile.open(Path(cmd[cmd.index('--output') + 1]), 'w') as tar:
            for name, data in members.items():
                member = tarfile.TarInfo(name)
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
        return done()
    monkeypatch.setattr(local, 'run', run)
    return manifest[0]


def test_containerd_store_export_follows_the_image_id_to_its_manifest(monkeypatch, tmp_path):
    manifest = _store_archive(monkeypatch)
    root = tmp_path / 'image'
    assert local.export('local/base', root) == f'oci-layout://{root}@{manifest}'
    (entry,) = json.loads((root / 'index.json').read_bytes())['manifests']
    assert entry['digest'] == manifest
    for path in (root / 'blobs/sha256').iterdir():
        assert hashlib.sha256(path.read_bytes()).hexdigest() == path.name


@pytest.mark.parametrize('case', ['manifest', 'layer', 'index', 'other_config'])
def test_containerd_store_export_refuses_anything_off_the_image_chain(monkeypatch, tmp_path, case):
    if case == 'other_config':
        _store_archive(monkeypatch, other_config=True)
    else:
        _store_archive(monkeypatch, tamper=lambda v: v[case][0])
    with pytest.raises(DockerError):
        local.export('local/base', tmp_path / 'image')
