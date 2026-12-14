# SPDX-License-Identifier: Apache-2.0
"""Source admission, isolated builds and the shared plugin lifecycle."""
import copy
import fcntl
import json
import os
import subprocess
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.plugin_overlay import generate
from boxmunge.project_builder import session as plugin_builder_session
from tests.test_plugin_lifecycle import manager as manager_fixture

manager = manager_fixture

IMAGE = 'sha256:' + 'a' * 64
MANIFEST = {'schema_version': 4, 'project': 'dashboard', 'plugin': {
    'name': 'dashboard', 'api': '>=1.0,<2.0', 'role': 'ui',
    'routes': {'host': 'ui'}, 'version': '1.2.3'}}


def stub_source_artifact(artifact):
    def build(paths, name, spec, before_build):
        before_build(artifact)
        return artifact
    return build


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / 'source'
    root.mkdir()
    (root / 'manifest.yml').write_text(yaml.safe_dump(MANIFEST))
    (root / 'Dockerfile').write_text('FROM scratch\nUSER root\nVOLUME /surprise\n')
    return root


@pytest.fixture
def source_build(paths, tree, monkeypatch):
    from boxmunge import plugin_source as source
    calls = []
    monkeypatch.setattr(source, "STAGING_ROOT", tree.parent)
    monkeypatch.setattr(source, 'run', lambda *a, **kw: SimpleNamespace(stdout='', returncode=0))
    monkeypatch.setattr(source, '_fetch', lambda p, spec, staging: (tree, 'bundle.tar.gz', '', 'b' * 64))
    def build(p, name, root, manifest, **kwargs):
        assert root != tree and root.is_relative_to(paths.upgrade_root)
        assert root.stat().st_uid == os.geteuid() and root.stat().st_mode & 0o077 == 0
        calls.append((name, manifest, (root / 'Dockerfile').read_text()))
        return IMAGE
    monkeypatch.setattr(source, '_build', build)
    return source, calls


def test_manifest_from_tree_root_and_local_image_recorded(paths, source_build):
    source, calls = source_build
    artifact = source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert artifact.manifest == MANIFEST and artifact.image_id == IMAGE
    assert artifact.version == '1.2.3' and artifact.commit_or_sha256 == 'b' * 64
    assert calls[0][0] == 'dashboard'


@pytest.mark.parametrize('change,reason', [
    ('outside', 'inside'), ('compose', 'compose.yml'), ('admin', 'admin'),
    ('schema', 'schema'), ('nested-compose', 'compose.yml'), ('name', 'name')])
def test_refuses_unsafe_tree(paths, tree, source_build, change, reason):
    source, calls = source_build
    manifest = copy.deepcopy(MANIFEST)
    if change == 'outside':
        manifest['plugin']['source'] = {'dockerfile': '../Dockerfile'}
    elif change in ('compose', 'nested-compose'):
        parent = tree if change == 'compose' else tree / 'nested'
        parent.mkdir(exist_ok=True)
        (parent / 'compose.yml').write_text('services: {}')
    elif change == 'admin':
        manifest['admin'] = {}
    elif change == 'schema':
        manifest['schema_version'] = 3
    else:
        manifest['plugin']['name'] = 'different'
    (tree / 'manifest.yml').write_text(yaml.safe_dump(manifest))
    with pytest.raises(ValueError, match=reason):
        source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert not calls


@pytest.mark.parametrize('bad', ['symlink', 'directory-link', 'hardlink', 'oversize', 'count', 'fifo'])
def test_fetch_as_deploy_then_root_copy_nofollow_bounded(tmp_path, tree, monkeypatch, bad):
    from boxmunge import plugin_source as source
    if bad == 'symlink':
        (tree / 'bad').symlink_to(tree / 'manifest.yml')
    elif bad == 'directory-link':
        (tree / 'bad').symlink_to(tmp_path, target_is_directory=True)
    elif bad == 'hardlink':
        os.link(tree / 'manifest.yml', tree / 'bad')
    elif bad == 'oversize':
        monkeypatch.setattr(source, 'MAX_TREE_BYTES', 1)
    elif bad == 'count':
        monkeypatch.setattr(source, 'MAX_TREE_FILES', 1)
    else:
        os.mkfifo(tree / 'bad')
    dest = tmp_path / 'build'
    dest.mkdir(mode=0o700)
    with pytest.raises((ValueError, OSError)):
        source._copy_tree(tree, dest)


def test_git_no_hooks_no_submodules_file_protocol_never(tmp_path, monkeypatch):
    from boxmunge import git_slot, plugin_source
    calls = []
    def run(argv, cwd, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(git_slot, 'run_as_deploy', run)
    monkeypatch.setattr(git_slot, 'running_as_root', lambda: False)
    monkeypatch.setattr(git_slot, 'mkdir_p_deploy', lambda path: None)
    with git_slot.source_fetch():
        git_slot.clone('ssh://git@example.com/repo', tmp_path / 'repo')
        git_slot.fetch(tmp_path)
    for argv, kwargs in calls:
        assert 'core.hooksPath=/dev/null' in argv
        assert 'protocol.file.allow=never' in argv
        assert '--no-recurse-submodules' in argv
        assert kwargs['supplementary_groups'] is False
    # The source fetch uses the slot helpers for every git operation.
    observed = []
    monkeypatch.setattr(git_slot, 'clone', lambda *a: observed.append('clone'))
    monkeypatch.setattr(git_slot, 'fetch', lambda *a: observed.append('fetch'))
    monkeypatch.setattr(git_slot, 'head_sha', lambda *a: 'c' * 40)
    monkeypatch.setattr(git_slot, 'resolve_ref', lambda *a: 'c' * 40)
    monkeypatch.setattr(git_slot, 'checkout_detached', lambda *a: observed.append('checkout'))
    result = plugin_source._fetch(None, {'git_url': 'ssh://git@example.com/repo', 'ref': 'main', 'path': '.'}, tmp_path)
    assert observed == ['clone', 'fetch', 'checkout'] and result[3] == 'c' * 40


def test_bundle_unpacked_as_deploy(paths, tmp_path, monkeypatch):
    from boxmunge import plugin_source as source
    calls = []
    def run(argv, cwd, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, json.dumps({'top': 'dashboard', 'sha256': 'b' * 64}), '')
    monkeypatch.setattr(source, 'run_as_deploy', run)
    result = source._fetch(paths, {'bundle': 'bundle.tar.gz'}, tmp_path)
    assert result[0] == tmp_path / 'dashboard'
    assert calls[0][0][-2] == str(paths.inbox / 'bundle.tar.gz')
    assert calls[0][1]['supplementary_groups'] is False
    assert 'extract_bundle' in ' '.join(calls[0][0])


def test_one_build_at_a_time_timeout_rate_limit(paths, source_build):
    from boxmunge.lock_file import open_root_lock
    source, calls = source_build
    fd = open_root_lock(paths, paths.upgrade_root / 'plugin-build.lock')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(ValueError, match='another plugin build'):
            source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    finally:
        os.close(fd)
    source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    with pytest.raises(ValueError, match='Wait'):
        source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert len(calls) == 1


def test_build_uses_plugin_worker_and_timeout_cache_cap(paths, tree, monkeypatch):
    from boxmunge import plugin_source as source, project_builder
    calls = []
    @contextmanager
    def session(name, **kwargs):
        assert name == 'dashboard' and kwargs['builder'] == 'boxmunge-build-dashboard'
        yield kwargs['builder']
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *args: ([], {}))
    monkeypatch.setattr(source, 'runtime_image', lambda image, root, **kw: IMAGE)
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        if 'build' in argv:
            Path(argv[argv.index('--iidfile') + 1]).write_text(IMAGE)
        return SimpleNamespace(stdout='', returncode=1 if 'inspect' in argv else 0)
    monkeypatch.setattr(source, 'run', run)
    assert source._build(paths, 'dashboard', tree, MANIFEST) == IMAGE
    build = next(c for c in calls if 'build' in c[0])
    assert build[1]['timeout'] == source.BUILD_TIMEOUT
    assert build[0][build[0].index('--network') + 1] == 'default'
    assert any('boxmunge-plugin/dashboard:aaaaaaaaaaaa' in c[0] for c in calls)
    create = next(c[0] for c in calls if c[0][:2] == ['docker', 'create'])
    assert create[create.index('--name') + 1] == 'boxmunge-plugin-keep-dashboard-aaaaaaaaaaaa'
    assert any('create' in c[0] and '--read-only' in c[0] for c in calls)


def test_build_cache_cap(monkeypatch):
    from boxmunge import project_builder
    calls = []
    monkeypatch.setattr(project_builder, 'run', lambda argv, **kw: calls.append(argv))
    project_builder._stop('dashboard', 'boxmunge-build-dashboard')
    prune = next(c for c in calls if 'prune' in c)
    assert prune[prune.index('--max-used-space') + 1] == '5000mb'
    assert project_builder.CACHE_MAX_MB == 5000


def test_overlay_local_id_and_bare_tag():
    assert generate('dashboard', IMAGE, 62000, 162000)['services']['ui']['image'] == IMAGE
    with pytest.raises(ValueError, match='pinned'):
        generate('dashboard', 'example/plugin:latest', 62000, 162000)


def test_dockerfile_volume_and_user_overridden_by_template():
    service = generate('dashboard', IMAGE, 62000, 162000, data_volume='data')['services']['ui']
    assert service['user'] == '62000:62000' and service['pull_policy'] == 'never'
    assert {m['target'] for m in service['volumes']} == {'/data', '/run/boxmunge'}
    assert next(m for m in service['volumes'] if m['target'] == '/data')['volume']['nocopy'] is True


def test_source_install_and_heal(manager, monkeypatch):
    from boxmunge import plugin_source as source
    artifact = source.SourceArtifact(MANIFEST, IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')
    monkeypatch.setattr(source, 'build_source', stub_source_artifact(artifact))
    result = manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert result['grant'] == {'dashboard': 'observe'} and result['release'] == {
        'kind': 'source', 'source': 'bundle.tar.gz', 'path': '.', 'ref': '',
        'commit_or_sha256': 'b' * 64, 'image_id': IMAGE, 'version': '1.2.3', 'previous': None, 'role': 'ui',
        'nonce': result['release']['nonce'], 'manifest_host': 'ui'}
    assert manager.heal() == []
    manager.backend.missing_images = [IMAGE]
    assert 'not on this box' in manager.heal()[0]


def test_source_install_confirmation_and_failure_keeps_held_site(manager, monkeypatch):
    from boxmunge import plugin_source as source
    from boxmunge.plugin_lifecycle import InstallFailed
    monkeypatch.setattr(source, 'build_source', stub_source_artifact(source.SourceArtifact(MANIFEST, IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')))
    with pytest.raises(ValueError, match='confirmed'):
        manager.install({'bundle': 'bundle.tar.gz'}, confirm=lambda prompt, **kw: False)
    assert not manager.store.path.exists()
    manager.backend.fail = 'activate'
    with pytest.raises(InstallFailed, match='503'):
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert manager.store.entries()['dashboard']['phase'] == 'failed'
    assert manager.backend.calls[-1] == 'withdraw'
    monkeypatch.setattr(source, 'build_source', lambda *a: (_ for _ in ()).throw(ValueError('build failed')))
    with pytest.raises(ValueError, match='build failed'):
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert manager.store.entries()['dashboard']['phase'] == 'failed'


def test_unknown_release_kind_refused_loudly(manager):
    from tests.test_plugin_lifecycle import install
    from boxmunge.state import StateError
    install(manager)
    entries = manager.store.entries()
    entries['dashboard']['release']['kind'] = 'mystery'
    with pytest.raises(ValueError, match='kind'):
        manager.store.write(entries)
    # A hand-edited root record is refused on reads too.
    manager.store.path.write_text(yaml.safe_dump({'version': 1, 'plugins': entries}))
    with pytest.raises(StateError, match='kind'):
        manager.store.read()


@pytest.mark.parametrize('flag', ['--version', '--publisher-issuer', '--publisher-subject', '--publisher-repository'])
def test_cli_source_registry_conflict(paths, monkeypatch, capsys, flag):
    from boxmunge.commands import plugin_cmd
    from tests.userns_helpers import ready_box
    ready_box(paths, monkeypatch)
    monkeypatch.setattr(plugin_cmd, 'require_stable_platform', lambda p: None)
    monkeypatch.setattr(plugin_cmd, 'root_lock', lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd.os, 'geteuid', lambda: 0)
    with pytest.raises(SystemExit) as exc:
        plugin_cmd.run(['install', '--source', 'bundle.tar.gz', flag, 'value'], paths)
    assert exc.value.code == 2
    assert '--source conflicts' in capsys.readouterr().err


def test_runtime_image_clears_inherited_volume_metadata(tmp_path, monkeypatch):
    import hashlib
    import tarfile
    from boxmunge import build_local_images, plugin_artifact, docker_run
    config = {'config': {'User': '0', 'Volumes': {'/surprise': {}, '/data': {}},
                         'Entrypoint': ['/app']}, 'rootfs': {'type': 'layers', 'diff_ids': []}}
    raw = json.dumps(config).encode()
    original = 'sha256:' + hashlib.sha256(raw).hexdigest()
    captured = []
    def export(image, layout):
        assert image == original
        blobs = layout / 'blobs' / 'sha256'
        blobs.mkdir(parents=True)
        (blobs / original[7:]).write_bytes(raw)
        manifest = {'config': {'digest': original}, 'layers': []}
        (blobs / ('b' * 64)).write_text(json.dumps(manifest))
        return f'oci-layout://{layout}@sha256:' + 'b' * 64
    def run(argv, **kwargs):
        if 'ls' in argv:
            return SimpleNamespace(stdout='', returncode=0)
        if 'load' in argv:
            with tarfile.open(argv[-1]) as archive:
                manifest = json.load(archive.extractfile('manifest.json'))[0]
                contents = archive.extractfile(manifest['Config']).read()
                pinned = 'sha256:' + hashlib.sha256(contents).hexdigest()
                assert manifest['Config'] == pinned[7:] + '.json'
                loaded = json.loads(contents)
                assert 'Volumes' not in loaded['config']
                assert loaded['config']['Entrypoint'] == ['/app']
                captured.append(pinned)
            return SimpleNamespace(stdout='')
        return SimpleNamespace(stdout=captured[0] + '\n')
    monkeypatch.setattr(build_local_images, 'export', export)
    monkeypatch.setattr(docker_run, 'run', run)
    assert plugin_artifact.runtime_image(original, tmp_path / 'image') == captured[0]
    assert not (tmp_path / 'image').exists()


def test_base_and_frontend_pinned_through_ledger(paths, tree, monkeypatch):
    from boxmunge import plugin_source as source
    from boxmunge.supply_chain import release_digests as release, ledger
    (tree / 'Dockerfile').write_text('# syntax=docker/dockerfile:1\nFROM alpine:3.22\n')
    original = release.resolve_release_digests
    probes = []
    def probe(ref):
        probes.append(ref)
        return 'sha256:' + 'd' * 64
    monkeypatch.setattr(release, 'resolve_release_digests', lambda *a, **kw: original(*a, **kw, probe=probe))
    contexts, args = source._pinned_contexts(paths, 'dashboard', tree, {'context': '.', 'dockerfile': 'Dockerfile'})
    assert probes == ['docker/dockerfile:1', 'alpine:3.22']
    assert args == {'BUILDKIT_SYNTAX': 'docker.io/docker/dockerfile@sha256:' + 'd' * 64}
    assert any('docker.io/library/alpine@sha256:' + 'd' * 64 in c for c in contexts)
    record = ledger.read_ledger(paths, 'dashboard')
    assert len(record.bases['ui']) == 2
    assert all(e.approved.digest == 'sha256:' + 'd' * 64 for e in record.bases['ui'].values())


@pytest.mark.parametrize('network', ['default', 'none', 'host'])
def test_build_network_is_default_or_none(paths, tree, source_build, network):
    source, calls = source_build
    manifest = copy.deepcopy(MANIFEST)
    manifest['build'] = {'network': network}
    (tree / 'manifest.yml').write_text(yaml.safe_dump(manifest))
    if network == 'host':
        with pytest.raises(ValueError, match='network'):
            source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
        assert not calls
    else:
        assert source.build_source(paths, None, {'bundle': 'bundle.tar.gz'}).manifest['build']['network'] == network


def test_git_source_path_confined_before_fetch(tmp_path, monkeypatch):
    from boxmunge import plugin_source as source, git_slot
    monkeypatch.setattr(git_slot, 'clone', lambda *a: pytest.fail('fetch must not run'))
    for path in ('../escape', '/etc', 'a/../../etc'):
        with pytest.raises(ValueError, match='inside'):
            source._fetch(None, {'git_url': 'ssh://git@example.com/repo', 'path': path}, tmp_path)


def test_source_cli_forwards_ref_path_and_yes(paths, monkeypatch, capsys):
    from boxmunge.commands import plugin_cmd
    seen = []
    monkeypatch.setattr(plugin_cmd, 'os', SimpleNamespace(**{**vars(os), 'geteuid': lambda: 0}))
    monkeypatch.setattr(plugin_cmd, 'root_lock', lambda *a: nullcontext())
    monkeypatch.setattr(plugin_cmd, 'require_stable_platform', lambda p: None)
    monkeypatch.setattr(plugin_cmd, 'DockerPluginBackend', lambda *a, **kw: None)
    def install(*a, **kw):
        seen.append((a, kw))
        return {'name': 'dashboard', 'host': 'ui.example.com'}
    monkeypatch.setattr(plugin_cmd, 'PluginManager', lambda *a: SimpleNamespace(install=install))
    plugin_cmd.run(['install', '--source', 'ssh://git@example.com/repo', '--ref', 'main', '--path', 'plugin', '--yes'], paths)
    assert seen[0][0] == ({'git_url': 'ssh://git@example.com/repo', 'ref': 'main', 'path': 'plugin'}, None, None)
    assert seen[0][1]['confirm_operate'] is True
    assert 'installed at' in capsys.readouterr().out


def test_source_cannot_replace_registry(manager, monkeypatch):
    from boxmunge import plugin_source as source
    from tests.test_plugin_lifecycle import install
    install(manager)
    before = manager.store.entries()
    monkeypatch.setattr(source, 'build_source', stub_source_artifact(source.SourceArtifact(MANIFEST, IMAGE, 'bundle.tar.gz', '', 'b' * 64, '1.2.3')))
    with pytest.raises(ValueError, match='source kind'):
        manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert manager.store.entries() == before


def test_source_build_failure_stops_worker(paths, tree, monkeypatch):
    from boxmunge import plugin_source as source, project_builder
    from boxmunge.docker_run import DockerError
    stopped = []
    @contextmanager
    def session(*a, **kw):
        try:
            yield kw['builder']
        finally:
            stopped.append(True)
    monkeypatch.setattr(project_builder, 'session', session)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *a: ([], {}))
    def fail(argv, **kwargs):
        if 'ls' in argv:
            return SimpleNamespace(stdout='', returncode=0)
        assert kwargs['timeout'] == source.BUILD_TIMEOUT
        raise DockerError('timed out')
    monkeypatch.setattr(source, 'run', fail)
    with pytest.raises(ValueError, match='timed out'):
        source._build(paths, 'dashboard', tree, MANIFEST)
    assert stopped == [True]


def test_source_git_restrictions_do_not_change_project_local_clones(monkeypatch, tmp_path):
    from boxmunge import git_slot
    calls = []
    monkeypatch.setattr(git_slot, 'running_as_root', lambda: False)
    monkeypatch.setattr(git_slot, 'run_as_deploy', lambda argv, *a, **kw: calls.append(argv) or SimpleNamespace(returncode=0))
    git_slot._git(['status'], tmp_path)
    assert 'protocol.file.allow=never' not in calls[-1]
    with git_slot.source_fetch():
        git_slot._git(['status'], tmp_path)
    assert 'protocol.file.allow=never' in calls[-1]
    git_slot._git(['status'], tmp_path)
    assert 'protocol.file.allow=never' not in calls[-1]


@pytest.mark.parametrize('bad', ['symlink', 'fifo', 'oversize'])
def test_root_held_rate_stamp_is_nofollow_bounded(paths, tree, source_build, tmp_path, bad):
    source, calls = source_build
    paths.upgrade_root.mkdir(exist_ok=True, mode=0o700)
    stamp = paths.upgrade_root / 'plugin-build-dashboard.time'
    if bad == 'symlink':
        outside = tmp_path / 'outside'
        outside.write_text('0')
        stamp.symlink_to(outside)
    elif bad == 'fifo':
        os.mkfifo(stamp)
    else:
        stamp.write_text('1' * 129)
    with pytest.raises(OSError):
        source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert not calls


def test_build_refuses_project_name_before_touching_its_worker(paths, source_build):
    from boxmunge.project_registry import add_project
    source, calls = source_build
    add_project('dashboard', paths)
    with pytest.raises(ValueError, match='ordinary|plugin Compose project'):
        source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert not calls


def test_local_project_bases_cannot_bypass_the_ledger(paths, tree):
    from boxmunge import plugin_source as source
    (tree / 'Dockerfile').write_text('FROM boxmunge.invalid/other/api:live\n')
    with pytest.raises(ValueError, match='base|ledger'):
        source._pinned_contexts(paths, 'dashboard', tree, {'context': '.', 'dockerfile': 'Dockerfile'})


def test_missing_version_uses_content_identity(paths, tree, source_build):
    source, calls = source_build
    manifest = copy.deepcopy(MANIFEST)
    del manifest['plugin']['version']
    (tree / 'manifest.yml').write_text(yaml.safe_dump(manifest))
    artifact = source.build_source(paths, None, {'bundle': 'bundle.tar.gz'})
    assert artifact.version == '0.0.0+bbbbbbbbbbbb'


def test_named_plugin_session_uses_existing_worker_and_cache(monkeypatch):
    from boxmunge import project_builder
    calls = []
    def ensure(name, **kwargs):
        calls.append(('ensure', name, kwargs))
        return kwargs['builder']
    monkeypatch.setattr(project_builder, 'ensure', ensure)
    monkeypatch.setattr(project_builder, '_stop', lambda *a: calls.append(('stop', *a)))
    with plugin_builder_session('dashboard', builder='boxmunge-build-dashboard') as builder:
        assert builder == 'boxmunge-build-dashboard'
    assert calls == [('ensure', 'dashboard', {'builder': 'boxmunge-build-dashboard'}),
                     ('stop', 'dashboard', 'boxmunge-build-dashboard')]


@pytest.fixture
def source_entry():
    return {'uid': 62000, 'data_limit_bytes': 256 * 1024**2, 'release': {
        'kind': 'source', 'source': 'ssh://git@example.com/repo', 'path': 'plugin', 'ref': 'main',
        'commit_or_sha256': 'b' * 64, 'image_id': IMAGE, 'version': '1.2.3', 'previous': None, 'role': 'ui'}}


def test_source_data_provision_uses_stable_source_identity(source_entry, monkeypatch):
    from boxmunge import plugin_storage as storage
    seen = []
    monkeypatch.setattr(storage, 'inspect', lambda name, binding, **kw: seen.append(binding) or 'data')
    monkeypatch.setattr(storage, 'require_room', lambda *a, **kw: 0)
    monkeypatch.setattr(storage, 'invalidate', lambda *a: None)
    monkeypatch.setattr(storage, 'run_helper', lambda *a, **kw: None)
    storage.ensure('dashboard', source_entry)
    source_entry['release'].update(image_id='sha256:' + 'd' * 64, ref='next', commit_or_sha256='c' * 40)
    storage.ensure('dashboard', source_entry)
    assert seen == [{'kind': 'source', 'source': 'ssh://git@example.com/repo', 'path': 'plugin'}] * 2
    assert 'publisher' not in source_entry['release']


def test_source_storage_background_registration_reconciles(paths, source_entry, monkeypatch):
    from boxmunge import plugin_storage as storage, plugin_store
    binding = {'kind': 'source', 'source': 'ssh://git@example.com/repo', 'path': 'plugin'}
    monkeypatch.setattr(storage, '_start_refresher_locked', lambda: None)
    grant = SimpleNamespace(phase='active', uid=62000, data_limit_bytes=source_entry['data_limit_bytes'],
                            release=copy.deepcopy(source_entry['release']))
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': grant})
    storage.invalidate('dashboard')
    try:
        token = storage._track('dashboard', source_entry, fresh=True, paths=paths)
        assert storage._reconcile('dashboard', token)
        assert storage.identity(grant.release) == binding
        assert storage._LABEL + '.source' in storage._labels('dashboard', binding)
        grant.release['source'] = 'ssh://git@example.com/different'
        assert not storage._reconcile('dashboard', token)
    finally:
        storage.invalidate('dashboard')


def test_source_data_backup_dispatch_has_no_publisher_pin(paths, source_entry, monkeypatch):
    from boxmunge.commands import backup_cmd
    from boxmunge import plugin_store
    paths.project_dir('dashboard').mkdir(parents=True)
    paths.backup_key.parent.mkdir(parents=True, exist_ok=True)
    paths.backup_key.touch()
    monkeypatch.setattr(backup_cmd, 'is_blocked', lambda *a: None)
    monkeypatch.setattr(paths, 'is_project_pre_registered', lambda *a: False)
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': SimpleNamespace(
        data_limit_bytes=source_entry['data_limit_bytes'], release=source_entry['release'])})
    seen = []
    monkeypatch.setattr(backup_cmd, '_run_backup_inner', lambda *a, **kw: seen.append(kw) or SimpleNamespace(rc=0))
    result = backup_cmd.snapshot_locked('dashboard', paths, signer=SimpleNamespace(require=lambda: None))
    assert result.rc == 0
    assert seen[0]['plugin_publisher'] == {'kind': 'source', 'source': 'ssh://git@example.com/repo', 'path': 'plugin'}


def test_dockerfile_nested_regular_file_accepted(tmp_path):
    from boxmunge import plugin_source as source
    (tmp_path / 'docker').mkdir()
    (tmp_path / 'docker' / 'Dockerfile').write_text('FROM scratch\n')
    source.check_dockerfile(tmp_path, 'docker/Dockerfile')


@pytest.mark.parametrize('layout', ['symlinked-file', 'symlinked-directory', 'directory', 'missing', 'empty-segment', 'trailing-slash'])
def test_dockerfile_confinement_at_build_time(tmp_path, layout):
    from boxmunge import plugin_source as source
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'Dockerfile').write_text('FROM scratch\n')
    tree = tmp_path / 'tree'
    tree.mkdir()
    value = 'Dockerfile'
    if layout == 'symlinked-file':
        (tree / 'Dockerfile').symlink_to(outside / 'Dockerfile')
    elif layout == 'symlinked-directory':
        (tree / 'docker').symlink_to(outside, target_is_directory=True)
        value = 'docker/Dockerfile'
    elif layout == 'directory':
        (tree / 'Dockerfile').mkdir()
    elif layout == 'empty-segment':
        (tree / 'a').mkdir()
        (tree / 'a' / 'Dockerfile').write_text('FROM scratch\n')
        value = 'a//Dockerfile'
    elif layout == 'trailing-slash':
        (tree / 'Dockerfile').write_text('FROM scratch\n')
        value = 'Dockerfile/'
    with pytest.raises(ValueError, match='Dockerfile'):
        source.check_dockerfile(tree, value)
