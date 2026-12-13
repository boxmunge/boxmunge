# SPDX-License-Identifier: Apache-2.0
"""Source URL admission, pre-build consent and failed image ownership."""
import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge import plugin_source as source
from tests.test_plugin_source import IMAGE, MANIFEST
from tests import test_plugin_source as fixtures

manager = fixtures.manager
source_build = fixtures.source_build
tree = fixtures.tree


@pytest.mark.parametrize('url', [
    'https://user:secret-marker@example.com/repo',
    'https://secret-marker@example.com/repo',
    'http://user:secret-marker@example.com/repo',
    'http://secret-marker@example.com/repo',
    'ssh://git:secret-marker@example.com/repo',
    'git://example.com/repo', 'file:///repo',
    'https://-host/repo', 'ssh://git@-host/repo',
    'https://example.com/-repo', 'git@host:-repo', 'git@-host:repo',
])
def test_source_url_refused_before_fetch_or_logging(manager, monkeypatch, capsys, caplog, url):
    monkeypatch.setattr(source, 'build_source', lambda *a: pytest.fail('must refuse before build'))
    before = manager.paths.audit_log.read_bytes()
    with pytest.raises(ValueError, match="SSH key.*known_hosts") as caught:
        manager.install({'git_url': url})
    assert manager.paths.audit_log.read_bytes() == before
    assert not manager.store.path.exists()
    sinks = str(caught.value) + capsys.readouterr().out + caplog.text
    sinks += ''.join(p.read_text(errors='replace') for p in manager.paths.root.rglob('*') if p.is_file())
    assert 'secret-marker' not in sinks
    with pytest.raises(ValueError):
        source.source_spec(url)


@pytest.mark.parametrize('url', ['git@host:repo', 'ssh://git@host/repo', 'https://host/repo'])
def test_safe_source_url_accepted(url):
    assert source.source_spec(url)['git_url'] == url


@pytest.mark.parametrize('answer', ['decline', 'no-terminal', 'yes', 'accept'])
def test_source_consent_precedes_build(manager, source_build, monkeypatch, capsys, answer):
    from boxmunge.commands.confirm import confirm
    from boxmunge import plugin_store
    import sys
    _, builds = source_build
    monkeypatch.setattr(plugin_store, 'installed', lambda p: manager.store.read() if manager.store.path.exists() else {})
    before_changes = []
    def prompt(command, **kwargs):
        assert kwargs == {'timeout': 300}
        assert not builds
        output = capsys.readouterr().out
        for value in ('bundle.tar.gz', 'b' * 64, 'dashboard', 'ui', 'ui.example.com'):
            assert value in output
        return answer == 'accept'
    if answer == 'no-terminal':
        monkeypatch.setattr(sys, 'stdin', SimpleNamespace(isatty=lambda: False))
        prompt = confirm
    if answer in ('decline', 'no-terminal'):
        with pytest.raises(ValueError, match='--yes'):
            manager.install({'bundle': 'bundle.tar.gz'}, confirm=prompt,
                            before_changes=lambda: before_changes.append(True))
        assert not builds and not before_changes
        assert not manager.store.path.exists()
        assert not (manager.paths.upgrade_root / 'plugin-build-dashboard.time').exists()
        if answer == 'no-terminal':
            assert '--yes' in capsys.readouterr().err
    else:
        result = manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=answer == 'yes', confirm=prompt)
        assert len(builds) == 1 and result['phase'] == 'active'
        if answer == 'yes':
            assert 'b' * 64 in capsys.readouterr().out


def test_credential_returned_by_fetch_never_reaches_sinks(manager, source_build, tree, monkeypatch, caplog, capsys):
    _, builds = source_build
    secret = 'secret-marker'
    monkeypatch.setattr(source, '_fetch', lambda *a: (tree, f'https://user:{secret}@host/repo', '', 'b' * 64))
    with pytest.raises(ValueError, match='SSH key') as caught:
        manager.install({'git_url': 'https://host/repo'}, confirm_operate=True)
    assert not builds
    sinks = str(caught.value) + caplog.text + str(capsys.readouterr())
    sinks += ''.join(p.read_text(errors='replace') for p in manager.paths.root.rglob('*') if p.is_file())
    assert secret not in sinks


@pytest.mark.parametrize('failure', ['create', 'build-command'])
def test_loaded_images_removed_on_later_build_failure(paths, tree, monkeypatch, failure):
    from boxmunge import project_builder
    calls = []
    @contextmanager
    def session(*a, **kw):
        yield kw['builder']
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *a: ([], {}))
    monkeypatch.setattr(source, 'runtime_image', lambda *a, **kw: IMAGE)
    def run(argv, **kw):
        calls.append(argv)
        if 'build' in argv:
            Path(argv[argv.index('--iidfile') + 1]).write_text(IMAGE)
            if failure == 'build-command':
                raise ValueError('after load')
        if 'create' in argv:
            raise ValueError('after load')
        return SimpleNamespace(stdout='', returncode=1 if 'inspect' in argv else 0)
    monkeypatch.setattr(source, 'run', run)
    with pytest.raises(ValueError, match='after load'):
        source._build(paths, 'dashboard', tree, MANIFEST)
    removed = [c[-1] for c in calls if c[:3] == ['docker', 'image', 'rm']]
    assert IMAGE in removed
    if failure == 'create':
        assert 'boxmunge-plugin/dashboard:aaaaaaaaaaaa' in removed


def test_snapshot_cleanup_failure_removes_unpublished_image(paths, source_build, monkeypatch):
    _, _ = source_build
    removed = []
    build = source._build
    rmtree = source.rmtree_nofollow
    def build_image(*a, **kw):
        kw['resources'].images.add(IMAGE)
        return build(*a, **kw)
    def remove_tree(path):
        rmtree(path)
        if path.name.startswith('plugin-source-'):
            raise OSError('snapshot cleanup failed')
    def run(argv, **kw):
        if 'rm' in argv:
            removed.append(argv[-1])
        return SimpleNamespace(stdout='', returncode=0)
    monkeypatch.setattr(source, '_build', build_image)
    monkeypatch.setattr(source, 'rmtree_nofollow', remove_tree)
    monkeypatch.setattr(source, 'run', run)
    with pytest.raises(OSError, match='snapshot cleanup failed'):
        source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert removed == [IMAGE]


@pytest.mark.parametrize('failure', ['manifest', 'preflight', 'check_provision', 'activate'])
def test_install_cleans_only_unpublished_images(manager, monkeypatch, failure):
    removed = []
    class Resources:
        def cleanup(self):
            removed.append(True)
    def build(*a, **kw):
        built = SimpleNamespace(manifest=MANIFEST, image_id=IMAGE, source='bundle.tar.gz', ref='',
                                commit_or_sha256='b' * 64, version='1.2.3', resources=Resources())
        if len(a) > 3:
            a[3](built)
        if failure == 'manifest':
            built.manifest = {**MANIFEST, 'project': 'different'}
        return built
    monkeypatch.setattr(source, 'build_source', build)
    manager.backend.fail = failure
    with pytest.raises((OSError, ValueError), match='project' if failure == 'manifest' else failure):
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert removed == ([] if failure == 'activate' else [True])
    if failure == 'activate':
        assert manager.store.entries()['dashboard']['phase'] == 'failed'
    else:
        assert not manager.store.entries()


def test_credential_in_artifact_refused_before_registration_or_storage_hash(manager, monkeypatch, capsys, caplog):
    from boxmunge import plugin_storage
    bindings = []
    labels = plugin_storage._labels
    def provision(name, entry, manifest):
        bindings.append(labels(name, plugin_storage.identity(entry['release'])))
    monkeypatch.setattr(manager.backend, 'check_provision', provision)
    def build(*a, **kw):
        built = source.SourceArtifact(MANIFEST, IMAGE, 'https://user:secret-marker@host/repo', '', 'b' * 64, '1.2.3')
        if len(a) > 3:
            a[3](built)
        return built
    monkeypatch.setattr(source, 'build_source', build)
    with pytest.raises(ValueError, match='SSH key') as caught:
        manager.install({'git_url': 'https://host/repo'}, confirm_operate=True)
    assert not bindings and not manager.store.path.exists()
    sinks = str(caught.value) + str(capsys.readouterr()) + caplog.text
    sinks += ''.join(p.read_text(errors='replace') for p in manager.paths.root.rglob('*') if p.is_file())
    assert 'secret-marker' not in sinks


@pytest.mark.parametrize('failure', [False, True])
def test_runtime_image_uses_loaded_identity_and_cleans_failed_load(tmp_path, monkeypatch, failure):
    import hashlib
    from boxmunge import build_local_images, docker_run, plugin_artifact
    calls = []
    config = {'config': {'Volumes': {'/surprise': {}}}, 'rootfs': {'type': 'layers', 'diff_ids': []}}
    raw = json.dumps(config).encode()
    config_id = hashlib.sha256(raw).hexdigest()
    loaded = 'sha256:' + 'c' * 64
    def export(image, layout):
        blobs = layout / 'blobs' / 'sha256'
        blobs.mkdir(parents=True)
        (blobs / config_id).write_bytes(raw)
        (blobs / ('b' * 64)).write_text(json.dumps({'config': {'digest': 'sha256:' + config_id}, 'layers': []}))
        return f'oci-layout://{layout}@sha256:' + 'b' * 64
    def run(argv, **kw):
        calls.append(argv)
        if 'inspect' in argv:
            if failure:
                raise ValueError('after load')
            return SimpleNamespace(stdout=loaded, returncode=0)
        return SimpleNamespace(stdout='', returncode=0)
    monkeypatch.setattr(build_local_images, 'export', export)
    monkeypatch.setattr(docker_run, 'run', run)
    if failure:
        with pytest.raises(ValueError, match='after load'):
            plugin_artifact.runtime_image(IMAGE, tmp_path / 'runtime')
        assert any(c[:3] == ['docker', 'image', 'rm'] for c in calls)
    else:
        assert plugin_artifact.runtime_image(IMAGE, tmp_path / 'runtime') == loaded
    assert any('load' in c for c in calls)
    assert not (tmp_path / 'runtime').exists()


def test_failed_build_keeps_preexisting_image_tag_and_retention(paths, tree, monkeypatch):
    from boxmunge import project_builder
    calls = []
    @contextmanager
    def session(*a, **kw):
        yield kw['builder']
        raise ValueError('worker stop failed')
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *a: ([], {}))
    monkeypatch.setattr(source, 'runtime_image', lambda *a, **kw: IMAGE)
    def run(argv, **kw):
        calls.append(argv)
        if 'build' in argv:
            Path(argv[argv.index('--iidfile') + 1]).write_text(IMAGE)
        return SimpleNamespace(stdout=IMAGE, returncode=0)
    monkeypatch.setattr(source, 'run', run)
    with pytest.raises(ValueError, match='worker stop failed'):
        source._build(paths, 'dashboard', tree, MANIFEST)
    assert not any('rm' in c for c in calls)


@pytest.mark.parametrize('timeout_at', [1, 2])
def test_source_confirmation_timeout_releases_all_locks(manager, source_build, monkeypatch, capsys, timeout_at):
    import fcntl
    from boxmunge.commands.confirm import confirm
    from boxmunge.lock_file import root_lock
    from boxmunge.fileutil import project_lock
    from boxmunge import plugin_store
    _, builds = source_build
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {})
    monkeypatch.setattr('sys.stdin', SimpleNamespace(isatty=lambda: True))
    waits, reads = [], []
    def answer(*args):
        assert len(waits) < timeout_at
        reads.append(True)
        return 'y'
    monkeypatch.setattr('builtins.input', answer)
    def expired(readers, writers, errors, timeout):
        assert timeout == 300
        # All four locks are held while waiting, and must be released on expiry.
        for path in (manager.paths.upgrade_lock, manager.paths.config / 'plugins.lock',
                     manager.paths.upgrade_root / 'plugin-build.lock',
                     manager.paths.project_lock_file('dashboard')):
            with path.open('rb') as handle, pytest.raises(BlockingIOError):
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        waits.append(timeout)
        return ([], [], []) if len(waits) == timeout_at else (readers, [], [])
    monkeypatch.setattr('select.select', expired)
    with pytest.raises(ValueError, match='not confirmed'):
        with root_lock(manager.paths, manager.paths.upgrade_lock):
            manager.install({'bundle': 'bundle.tar.gz'}, confirm=confirm,
                            operate=['myapp'] if timeout_at == 2 else None)
    assert not builds
    assert len(waits) == timeout_at and len(reads) == timeout_at - 1
    assert not manager.store.path.exists()
    assert not (manager.paths.upgrade_root / 'plugin-build-dashboard.time').exists()
    assert 'Not confirmed within 5 minutes; nothing was built.' in capsys.readouterr().out
    for path in (manager.paths.upgrade_lock, manager.paths.config / 'plugins.lock',
                 manager.paths.upgrade_root / 'plugin-build.lock'):
        with path.open('rb') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    with project_lock('dashboard', manager.paths):
        pass


def test_post_load_worker_failure_removes_image_tag_and_retention(paths, tree, monkeypatch):
    from boxmunge import project_builder
    from boxmunge.platform_names import plugin_image_tag, plugin_retention_name
    calls = []
    @contextmanager
    def session(*a, **kw):
        yield kw['builder']
        raise ValueError('worker stop failed after load')
    def run(argv, **kw):
        calls.append(argv)
        if 'build' in argv:
            Path(argv[argv.index('--iidfile') + 1]).write_text(IMAGE)
        return SimpleNamespace(stdout='', returncode=1 if 'inspect' in argv else 0)
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *a: ([], {}))
    monkeypatch.setattr(source, 'runtime_image', lambda *a, **kw: IMAGE)
    monkeypatch.setattr(source, 'run', run)
    with pytest.raises(ValueError, match='after load'):
        source._build(paths, 'dashboard', tree, MANIFEST)
    assert ['docker', 'image', 'rm', IMAGE] in calls
    assert ['docker', 'image', 'rm', plugin_image_tag('dashboard', IMAGE)] in calls
    assert ['docker', 'container', 'rm', '-f', '-v', plugin_retention_name('dashboard', IMAGE)] in calls


@pytest.mark.parametrize('accept_operate', [False, True])
def test_source_operate_consent_also_precedes_build(manager, source_build, accept_operate):
    _, builds = source_build
    prompts = []
    def prompt(command, **kwargs):
        assert not builds
        assert kwargs == {'timeout': 300}
        prompts.append(command)
        return len(prompts) == 1 or accept_operate
    if accept_operate:
        assert manager.install({'bundle': 'bundle.tar.gz'}, operate=['myapp'], confirm=prompt)['phase'] == 'active'
        assert len(builds) == 1
    else:
        with pytest.raises(ValueError, match='not confirmed'):
            manager.install({'bundle': 'bundle.tar.gz'}, operate=['myapp'], confirm=prompt)
        assert not builds
        assert not manager.store.path.exists()
    assert len(prompts) == 2
