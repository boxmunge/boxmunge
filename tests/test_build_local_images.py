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
def test_pinned_contexts_come_from_the_host_pulled_by_digest_if_missing(setup_model, tmp_path, pull, present_locally):
    """Every registry fetch goes through the daemon (its mirrors, proxies and
    credentials), never the worker's own network; a pull moves no tag."""
    services, present, calls, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM base',
                                'additional_contexts': {'base': 'docker-image://' + DIGEST}}}
    if present_locally:
        present.add(DIGEST)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=pull, builder='boxmunge-shop') as command:
        overlay = yaml.safe_load(Path(command[-1]).read_text())
        assert overlay['services']['web']['build']['additional_contexts']['base'].startswith('oci-layout://')
    assert exports == [DIGEST]
    assert [cmd for cmd in calls if cmd[1] == 'pull'] == (
        [] if present_locally else [['docker', 'pull', '--', DIGEST]])


@pytest.mark.parametrize('pull', [False, True])
def test_a_digest_from_comes_from_the_host(setup_model, tmp_path, pull):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {DIGEST}'}}
    present.add(DIGEST)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=pull, builder='boxmunge-shop'):
        pass
    assert exports == [DIGEST]


def test_a_pull_that_leaves_no_image_fails_noisily(setup_model, tmp_path, monkeypatch):
    services, _, _, _ = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {DIGEST}'}}
    monkeypatch.setattr(local, 'local_image', lambda ref: None)
    with pytest.raises(DockerError, match='not in the local image store'):
        with local.compose_contexts(_target(tmp_path), paths=None, pull=True, builder='boxmunge-shop'):
            pass


@pytest.mark.parametrize('pull', [False, True])
def test_own_platform_base_is_exported_under_every_pull_mode(setup_model, tmp_path, pull):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {PLATFORM}'}}
    present.add(PLATFORM)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=pull, builder='boxmunge-shop') as command:
        overlay = yaml.safe_load(Path(command[-1]).read_text())
        assert overlay['services']['web']['build']['additional_contexts']
    assert exports == [PLATFORM]


def test_only_selected_builds_and_service_context_dependencies_are_exported(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services.update({name: {'build': {'dockerfile_inline': f'FROM local/{name}'}}
                     for name in ['web', 'base', 'unused']})
    services['web']['build']['additional_contexts'] = {'built': 'service:base'}
    present.update(f'local/{name}' for name in services)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=False, builder='boxmunge-shop', services=['web']):
        pass
    assert set(exports) == {'local/web', 'local/base'}


def test_pulling_build_does_not_export_local_tagged_registry_base(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM alpine:latest'}}
    present.add('alpine:latest')
    with local.compose_contexts(_target(tmp_path), paths=None, pull=True, builder='boxmunge-shop'):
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


@pytest.fixture
def home(monkeypatch, tmp_path):
    home = tmp_path / 'home'
    home.mkdir(mode=0o755)
    monkeypatch.setattr(local, '_home', lambda: home)
    return home


@pytest.mark.parametrize('failure', [None, 'export', 'build'])
def test_exports_use_the_callers_private_disk_cache_and_always_clean_up(monkeypatch, home, failure):
    import os
    monkeypatch.setattr(local, 'local_image', lambda ref: SimpleNamespace(image_id='same-image'))
    exports, directories = [], []
    def export(ref, root):
        exports.append(ref)
        directories.append(root.parent)
        assert root.parent.parent == home / '.cache' / 'boxmunge-build'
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
                             'alias': 'local/alias'}) as (root, contexts):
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
    assert (home / '.cache' / 'boxmunge-build').stat().st_mode & 0o777 == 0o700


def test_the_callers_home_comes_from_the_user_database(monkeypatch):
    import os
    import pwd
    monkeypatch.setenv('HOME', '/elsewhere')
    assert local._home() == Path(pwd.getpwuid(os.geteuid()).pw_dir)


@pytest.mark.parametrize('link', ['.cache', '.cache/boxmunge-build'])
def test_export_parent_refuses_a_link(home, tmp_path, link):
    other = tmp_path / 'outside'
    other.mkdir()
    if link != '.cache':
        (home / '.cache').mkdir()
    (home / link).symlink_to(other, target_is_directory=True)
    with pytest.raises(OSError):
        with local.contexts({'base': 'local/base'}):
            pytest.fail('linked export directory accepted')
    assert list(other.iterdir()) == []


@pytest.mark.parametrize('where, mode, message', [
    ('', 0o777, 'not writable by other users'),
    ('.cache', 0o777, 'not writable by other users'),
    ('.cache/boxmunge-build', 0o750, 'mode 0700')])
def test_export_parent_refuses_a_directory_others_can_reach(home, where, mode, message):
    target = home / where
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(mode)
    with pytest.raises(DockerError, match=message):
        with local.contexts({'base': 'local/base'}):
            pytest.fail('shared export directory accepted')


def test_explicit_pull_false_build_exports_local_bases_in_a_pulling_invocation(setup_model, tmp_path):
    services, present, _, exports = setup_model
    services['web'] = {'build': {'pull': False, 'dockerfile_inline': 'FROM local/base',
                                'additional_contexts': {'extra': 'docker-image://local/extra'}}}
    present.update(['local/base', 'local/extra'])
    with local.compose_contexts(_target(tmp_path), paths=None, pull=True, builder='boxmunge-shop'):
        pass
    assert set(exports) == {'local/base', 'local/extra'}


def test_services_and_stages_sharing_an_image_use_one_export(setup_model, monkeypatch, home, tmp_path):
    services, present, _, _ = setup_model
    services.update({name: {'build': {'dockerfile_inline':
        'FROM local/base AS first\nFROM local/base AS second\nRUN true'}}
        for name in ('web', 'worker')})
    present.add('local/base')
    monkeypatch.setattr(local, 'contexts', _REAL_CONTEXTS)
    exported, scratch = [], []
    def export(ref, root):
        exported.append(ref)
        scratch.append(root.parent)
        return f'oci-layout://{root}'
    monkeypatch.setattr(local, 'export', export)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=False, builder='boxmunge-shop') as command:
        override = yaml.safe_load(Path(command[-1]).read_text())
        contexts = [next(iter(svc['build']['additional_contexts'].values()))
                    for svc in override['services'].values()]
        assert len(contexts) == 2 and contexts[0] == contexts[1]
    assert exported == ['local/base']
    assert all(not root.exists() for root in scratch)


def test_exports_a_killed_build_left_are_swept_but_fresh_ones_kept(monkeypatch, home):
    import os
    import time
    monkeypatch.setattr(local, 'local_image', lambda ref: None)
    parent = home / '.cache' / 'boxmunge-build'
    parent.mkdir(parents=True, mode=0o700)
    stale, fresh = parent / 'build-exports-old', parent / 'build-exports-new'
    for d in (stale, fresh):
        (d / '0').mkdir(parents=True)
    old = time.time() - local.STALE_SECONDS - 60
    os.utime(stale, (old, old))
    with local.contexts({}):
        pass
    assert not stale.exists() and fresh.exists()


def test_a_failed_host_pull_explains_itself(setup_model, tmp_path, monkeypatch):
    services, _, _, _ = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {DIGEST}'}}
    def run(cmd, **kwargs):
        if cmd[1] == 'pull':
            assert kwargs['timeout'] == local.PULL_TIMEOUT
            raise DockerError('manifest unknown')
        return subprocess.CompletedProcess(cmd, 0, json.dumps({'services': services}), '')
    monkeypatch.setattr(local, 'run', run)
    with pytest.raises(DockerError, match='pinned by digest and not on this box') as raised:
        with local.compose_contexts(_target(tmp_path), paths=None, pull=True, builder='boxmunge-shop'):
            pass
    assert 'manifest unknown' in str(raised.value) and f'docker pull {DIGEST}' in str(raised.value)


def test_the_override_grants_bake_read_access_to_this_builds_exports_only(setup_model, tmp_path):
    """Compose grants bake `--allow fs.read` for plain-path contexts; a plain
    context at the export root lets the oci-layout contexts under it be read,
    with bake's check still on for every other path."""
    services, present, _, _ = setup_model
    services['web'] = {'build': {'dockerfile_inline': f'FROM {DIGEST}'}}
    services['api'] = {'build': {'dockerfile_inline': 'FROM python:3.13'}}
    present.add(DIGEST)
    with local.compose_contexts(_target(tmp_path), paths=None, pull=True, builder='boxmunge-shop') as command:
        overlay = yaml.safe_load(Path(command[-1]).read_text())
    contexts = overlay['services']['web']['build']['additional_contexts']
    assert contexts[local.EXPORTS_CONTEXT] == str(tmp_path)
    assert all(v.startswith('oci-layout://') for k, v in contexts.items() if k != local.EXPORTS_CONTEXT)
    assert 'api' not in overlay['services']


@pytest.mark.parametrize('dockerfile', [
    None,  # named as an additional context
    'FROM alpine AS boxmunge-exports\nRUN true',
    'FROM alpine \\\n  AS Boxmunge-Exports\nRUN true',  # continued onto a second line
    'FROM alpine\nCOPY --from=boxmunge-exports /local-images.yml /x',
    'FROM boxmunge-exports',
    'FROM alpine\nRUN --mount=from=boxmunge-exports,target=/m true'])
def test_the_exports_context_name_is_reserved(setup_model, tmp_path, dockerfile):
    services, _, _, _ = setup_model
    if dockerfile is None:
        services['web'] = {'build': {'dockerfile_inline': 'FROM alpine',
                                    'additional_contexts': {local.EXPORTS_CONTEXT: './x'}}}
    else:
        services['web'] = {'build': {'dockerfile_inline': dockerfile}}
    with pytest.raises(DockerError, match='reserves'):
        with local.compose_contexts(_target(tmp_path), paths=None, pull=False, builder='boxmunge-shop'):
            pass


def test_a_similar_name_is_not_reserved(setup_model, tmp_path):
    services, _, _, _ = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM alpine AS boxmunge-exports2\nRUN true'}}
    with local.compose_contexts(_target(tmp_path), paths=None, pull=False, builder='boxmunge-shop'):
        pass


@pytest.mark.parametrize('present_locally', [False, True])
def test_a_build_records_its_use_and_only_a_pull_of_its_own(setup_model, tmp_path, monkeypatch, paths, present_locally):
    """note_use runs before the lookup and the pull; note_pull only when the
    base was absent and boxmunge pulled it."""
    services, present, calls, _ = setup_model
    services['web'] = {'build': {'dockerfile_inline': 'FROM base',
                                'additional_contexts': {'base': 'docker-image://' + DIGEST}}}
    if present_locally:
        present.add(DIGEST)
    events = []
    monkeypatch.setattr(local, 'note_use', lambda p, ref: events.append(('use', p, ref)))
    monkeypatch.setattr(local, 'note_pull', lambda p, ref: events.append(('pull', p, ref)))
    run = local.run

    def spying(cmd, **kwargs):
        if cmd[1] == 'pull':
            events.append(('docker pull',))
        return run(cmd, **kwargs)
    monkeypatch.setattr(local, 'run', spying)
    with local.compose_contexts(_target(tmp_path), paths=paths, pull=False, builder='boxmunge-shop'):
        pass
    assert events == ([('use', paths, DIGEST)] if present_locally else
                      [('use', paths, DIGEST), ('docker pull',), ('pull', paths, DIGEST)])
