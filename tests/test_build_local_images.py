# SPDX-License-Identifier: Apache-2.0
"""Local-only base selection and the lifetime of disk-backed OCI exports."""
import json
import subprocess
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from boxmunge import build_local_images as local
from boxmunge.docker_run import DockerError

DIGEST = 'alpine@sha256:' + 'a' * 64
PLATFORM = 'boxmunge.invalid/shop/base'
_REAL_CONTEXTS = local.contexts
_REAL_COMPOSE_CONTEXTS = local.compose_contexts


@pytest.fixture(autouse=True)
def real_transport(_project_builds_without_daemon, monkeypatch):
    # This module tests the transport itself; retain all other daemon guards.
    monkeypatch.setattr(local, 'contexts', _REAL_CONTEXTS)
    monkeypatch.setattr(local, 'compose_contexts', _REAL_COMPOSE_CONTEXTS)


def _target(tmp_path):
    return SimpleNamespace(command=lambda: ['docker', 'compose'],
                           compose=SimpleNamespace(cwd=tmp_path, project_directory=None))


@pytest.fixture
def setup_model(monkeypatch, tmp_path):
    calls, exports, present = [], [], set()
    model = {'services': {}}
    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'pull':
            assert cmd[2] == '--'
            present.add(cmd[3])
            return subprocess.CompletedProcess(cmd, 0, '', '')
        return subprocess.CompletedProcess(cmd, 0, json.dumps(model), '')
    @contextmanager
    def contexts(refs):
        results = {}
        for key, ref in refs.items():
            exports.append(ref)
            results[key] = f'oci-layout://{tmp_path}/{len(exports)}'
        yield tmp_path, results
    monkeypatch.setattr(local, 'run', run)
    monkeypatch.setattr(local, 'local_image',
                        lambda ref: SimpleNamespace(image_id=ref) if ref in present else None)
    monkeypatch.setattr(local, 'contexts', contexts)
    return model['services'], present, calls, exports


@pytest.mark.parametrize('pull', [False, True])
@pytest.mark.parametrize('present_locally', [False, True])
def test_registry_digest_contexts_are_not_exported(setup_model, tmp_path, pull, present_locally):
    services, present, calls, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM base',
                                'additional_contexts': {'base': 'docker-image://' + DIGEST}}}
    if present_locally:
        present.add(DIGEST)
    with local.compose_contexts(_target(tmp_path), pull=pull, builder='boxmunge-shop') as command:
        assert command == ['docker', 'compose']
    assert exports == []
    assert [cmd for cmd in calls if cmd[1] == 'pull'] == (
        [] if present_locally else [['docker', 'pull', '--', DIGEST]])


@pytest.mark.parametrize('pull', [False, True])
def test_digest_from_is_not_exported_even_when_the_host_has_it(setup_model, tmp_path, pull):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {DIGEST}'}}
    present.add(DIGEST)
    with local.compose_contexts(_target(tmp_path), pull=pull, builder='boxmunge-shop'):
        pass
    assert exports == []


@pytest.mark.parametrize('pull', [False, True])
def test_own_platform_base_is_exported_under_every_pull_mode(setup_model, tmp_path, pull):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {PLATFORM}'}}
    present.add(PLATFORM)
    with local.compose_contexts(_target(tmp_path), pull=pull, builder='boxmunge-shop') as command:
        overlay = yaml.safe_load(Path(command[-1]).read_text())
        assert overlay['services']['web']['build']['additional_contexts']
    assert exports == [PLATFORM]


def test_only_selected_builds_and_service_context_dependencies_are_exported(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services.update({name: {'build': {'dockerfile_inline': f'FROM local/{name}'}}
                     for name in ['web', 'base', 'unused']})
    services['web']['build']['additional_contexts'] = {'built': 'service:base'}
    present.update(f'local/{name}' for name in services)
    with local.compose_contexts(_target(tmp_path), pull=False, builder='boxmunge-shop', services=['web']):
        pass
    assert set(exports) == {'local/web', 'local/base'}


def test_pulling_build_does_not_export_local_tagged_registry_base(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM alpine:latest'}}
    present.add('alpine:latest')
    with local.compose_contexts(_target(tmp_path), pull=True, builder='boxmunge-shop'):
        pass
    assert exports == []


def test_failed_save_removes_its_partial_archive(monkeypatch, tmp_path):
    monkeypatch.setattr(local, 'local_image', lambda ref: SimpleNamespace(image_id='sha256:' + 'a' * 64))
    def save(cmd, **kwargs):
        Path(cmd[cmd.index('--output') + 1]).write_bytes(b'partial')
        raise DockerError('save failed')
    monkeypatch.setattr(local, 'run', save)
    with pytest.raises(DockerError, match='save failed'):
        local.export('local/base', tmp_path / 'image')
    assert not (tmp_path / 'image' / 'export.tar').exists()


@pytest.mark.parametrize('root_build', [False, True], ids=['deploy', 'root'])
@pytest.mark.parametrize('failure', [None, 'export', 'build'])
def test_exports_use_private_disk_state_for_each_caller_and_always_clean_up(
        monkeypatch, paths, root_build, failure):
    import os
    monkeypatch.setattr(local, 'running_as_root', lambda: root_build)
    monkeypatch.setattr(local, 'local_image', lambda ref: SimpleNamespace(image_id='same-image'))
    exports, directories = [], []
    def export(ref, root):
        exports.append(ref)
        directories.append(root.parent)
        assert root.parent.parent == (paths.upgrade_root if root_build else paths.state)
        assert root.parent.stat().st_mode & 0o777 == 0o700
        assert root.parent.stat().st_uid == os.geteuid()
        root.mkdir()
        (root / 'partial').write_bytes(b'data')
        if failure == 'export':
            raise DockerError('export failed')
        return 'oci-layout://' + str(root)
    monkeypatch.setattr(local, 'export', export)
    def build():
        with local.contexts({'stage': 'local/base', 'service': 'local/base',
                             'alias': 'local/alias'}, paths=paths) as (root, contexts):
            assert len(set(contexts.values())) == 1
            assert root.exists()
            if failure == 'build':
                raise DockerError('build failed')
    if failure:
        with pytest.raises(DockerError, match=failure + ' failed'):
            build()
    else:
        build()
        build()  # fresh directory on the next build, even for the same base
        assert directories[0] != directories[1]
    assert exports == ['local/base'] * (2 if failure is None else 1)
    assert all(not directory.exists() for directory in directories)
    if root_build:
        assert paths.upgrade_root.stat().st_mode & 0o777 == 0o700
        assert not list(paths.state.glob('build-exports-*'))


@pytest.mark.parametrize('root_build', [False, True], ids=['deploy', 'root'])
def test_export_parent_refuses_symlink(monkeypatch, paths, root_build, tmp_path):
    import shutil
    monkeypatch.setattr(local, 'running_as_root', lambda: root_build)
    parent = paths.upgrade_root if root_build else paths.state
    if parent.exists():
        shutil.rmtree(parent)
    other = tmp_path / 'outside'
    other.mkdir()
    parent.symlink_to(other, target_is_directory=True)
    with pytest.raises(OSError):
        with local.contexts({'base': 'local/base'}, paths=paths):
            pytest.fail('symlink parent accepted')
    assert list(other.iterdir()) == []


def test_root_export_parent_refuses_other_user_writable_directory(monkeypatch, paths):
    monkeypatch.setattr(local, 'running_as_root', lambda: True)
    paths.upgrade_root.mkdir(mode=0o777)
    paths.upgrade_root.chmod(0o777)
    with pytest.raises(DockerError, match='mode 0700'):
        with local.contexts({'base': 'local/base'}, paths=paths):
            pytest.fail('writable root state accepted')


def test_explicit_pull_false_build_exports_local_bases_in_a_pulling_invocation(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'pull': False, 'dockerfile_inline': 'FROM local/base',
                                'additional_contexts': {'extra': 'docker-image://local/extra'}}}
    present.update(['local/base', 'local/extra'])
    with local.compose_contexts(_target(tmp_path), pull=True, builder='boxmunge-shop'):
        pass
    assert set(exports) == {'local/base', 'local/extra'}


def test_services_and_stages_sharing_an_image_use_one_export(setup_model, monkeypatch, paths, tmp_path):
    services, present, _, _ = setup_model
    services.update({name: {'build': {'dockerfile_inline':
        'FROM local/base AS first\nFROM local/base AS second\nRUN true'}}
        for name in ('web', 'worker')})
    present.add('local/base')
    monkeypatch.setattr(local, 'contexts', _REAL_CONTEXTS)
    monkeypatch.setattr(local, 'BoxPaths', lambda: paths)
    monkeypatch.setattr(local, 'running_as_root', lambda: False)
    exported, scratch = [], []
    def export(ref, root):
        exported.append(ref)
        scratch.append(root.parent)
        return f'oci-layout://{root}'
    monkeypatch.setattr(local, 'export', export)
    with local.compose_contexts(_target(tmp_path), pull=False, builder='boxmunge-shop') as command:
        override = yaml.safe_load(Path(command[-1]).read_text())
        contexts = [next(iter(svc['build']['additional_contexts'].values()))
                    for svc in override['services'].values()]
        assert len(contexts) == 2 and contexts[0] == contexts[1]
    assert exported == ['local/base']
    assert all(not root.exists() for root in scratch)
