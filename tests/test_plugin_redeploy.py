# SPDX-License-Identifier: Apache-2.0
"""Source redeploy identity, spool boundaries and recoverable swaps."""
import copy
import json
import os
import stat
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from tests.test_plugin_source import MANIFEST, IMAGE, source_build as source_build_fixture, tree as tree_fixture
from tests.test_plugin_lifecycle import manager as manager_fixture

source_build = source_build_fixture
tree = tree_fixture
manager = manager_fixture

OLD = IMAGE
NEW = 'sha256:' + 'c' * 64
NONCE = 'd' * 32
REQUEST = {'v': 1, 'id': 'a' * 16, 'plugin': 'dashboard', 'action': 'deploy'}


def release(image=OLD):
    return {'kind': 'source', 'source': 'bundle.tar.gz', 'path': '.', 'ref': '',
            'commit_or_sha256': 'b' * 64, 'image_id': image, 'version': '1.2.3',
            'previous': None, 'role': 'ui', 'nonce': NONCE, 'manifest_host': 'ui'}


@pytest.fixture
def runner(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, "OWNER", os.getuid())
    monkeypatch.setattr(plugin_policy, "GROUP", os.getgid())
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_store import PluginStore
    from boxmunge.plugin_source import SourceArtifact
    store = PluginStore(paths, owner=os.getuid())
    entry = {'revision': 'revision-before', 'grant': {}, 'all': 'observe', 'host': 'ui.example.com',
             'uid': 62000, 'security_view': False, 'phase': 'active', 'release': release()}
    entry['release']['commit_or_sha256'] = 'e'*64
    store.write({'dashboard': entry})
    paths.audit_log.touch()
    backend = SimpleNamespace(running=OLD, fail=False, missing=set(), held=False)
    backend.image_present = lambda image: image not in backend.missing
    backend.current_image = lambda name: backend.running
    def start(name, entry, entries):
        backend.running = entry['release']['image_id']
        if backend.fail and backend.running == NEW:
            raise ValueError('unhealthy new image')
    backend.redeploy = start
    def withdraw(name, entry, entries):
        backend.held, backend.running = True, None
    backend.withdraw = withdraw
    backend.wait_healthy = lambda name, image: None
    monkeypatch.setattr(rd, 'build_source', lambda p, n, spec, before_build, **kw: (
        before_build(SourceArtifact(copy.deepcopy(MANIFEST), '', spec.get('bundle', spec.get('git_url')), spec.get('ref', ''), 'e' * 64, '2.0.0')),
        SourceArtifact(copy.deepcopy(MANIFEST), NEW, spec.get('bundle', spec.get('git_url')), spec.get('ref', ''), 'e' * 64, '2.0.0'))[1])
    monkeypatch.setattr(rd, 'prune_images', lambda *a, **kw: None)
    monkeypatch.setattr(rd, 'require_stable_platform', lambda p: None)
    monkeypatch.setattr(rd, 'scan_image', lambda *a: None)
    return rd.Runner(paths, backend, store=store), backend


@pytest.mark.parametrize('extra', [{}, {'ref': 'main'}, {'ref': 'refs/heads/feature/x'}, {'ref': 'a' * 40}, {'bundle': 'upload-v2.tar.gz'}])
def test_request_closed_grammar_accepts(extra):
    from boxmunge.plugin_redeploy import parse_request
    assert parse_request(json.dumps({**REQUEST, **extra}).encode()) == {**REQUEST, **extra}


@pytest.mark.parametrize('change', [
    {'v': True}, {'v': 2}, {'id': '../x'}, {'id': 'A' * 16}, {'plugin': '../x'},
    {'plugin': '-bad'}, {'action': 'install'}, {'nonce': NONCE}, {'source': 'elsewhere'},
    {'path': '..'}, {'requested_by': 0}, {'ref': '-main'}, {'ref': 'x..y'}, {'ref': 'x@{y'},
    {'ref': 'x y'}, {'ref': 'a:b'}, {'ref': 'x\\y'}, {'ref': 'x.lock'}, {'ref': ''},
    {'bundle': '../x.tar.gz'}, {'bundle': '/x'}, {'bundle': '.hidden'}, {'bundle': '-x'},
    {'bundle': 'x/y'}, {'bundle': 'x\\y'}, {'bundle': ''}, {'bundle': 'x', 'ref': 'main'},
    {'action': 'rollback', 'ref': 'main'}, {'plugin': 4}, {'ref': 5}, {'bundle': None}])
def test_request_closed_grammar_refuses(change):
    from boxmunge.plugin_redeploy import parse_request
    with pytest.raises(ValueError):
        parse_request(json.dumps({**REQUEST, **change}).encode())


@pytest.mark.parametrize('raw', [b'[]', b'null', b'{"v":1,"v":1}', b'{' , b'\xff', b' ' * 4097])
def test_request_malformed_duplicate_oversize(raw):
    from boxmunge.plugin_redeploy import parse_request
    with pytest.raises(ValueError):
        parse_request(raw)


def test_first_install_nonce(manager, monkeypatch):
    from boxmunge import plugin_source
    artifact = plugin_source.SourceArtifact(copy.deepcopy(MANIFEST), OLD, 'bundle.tar.gz', '', 'b'*64, '1.2.3')
    def build(p, name, spec, before_build):
        before_build(artifact)
        return artifact
    monkeypatch.setattr(plugin_source, 'build_source', build)
    first = manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert len(first['release']['nonce']) == 32
    int(first['release']['nonce'], 16)
    assert first['release']['manifest_host'] == 'ui'
    second = manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    assert second['release']['nonce'] == first['release']['nonce']


@pytest.mark.parametrize('change,why', [
    ('kind', 'source'), ('nonce', 'before redeploys existed'), ('phase', 'active'),
    ('source', 'installed source'), ('name', 'name'), ('role', 'role'),
    ('host', 'host'), ('schema', 'schema')])
def test_identity_refusals(runner, monkeypatch, change, why):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    entries = run.store.entries()
    entry = entries['dashboard']
    if change == 'kind':
        entry['release'] = {'image': 'example/repo@sha256:' + 'f'*64, 'version': '1.0.0', 'role': 'ui'}
    elif change == 'nonce':
        del entry['release']['nonce']
    elif change == 'phase':
        entry['phase'] = 'failed'
    elif change == 'source':
        entry['release']['source'] = 'ssh://git@example.com/repo'
        entry['release']['commit_or_sha256'] = 'b' * 40
    else:
        manifest = copy.deepcopy(MANIFEST)
        if change == 'schema':
            manifest['schema_version'] = 3
        elif change == 'name':
            manifest['plugin']['name'] = 'another'
        elif change == 'role':
            manifest['plugin']['role'] = 'service'
        else:
            manifest['plugin']['routes']['host'] = 'changed'
        from boxmunge.plugin_source import SourceArtifact
        def build(p, n, spec, before_build, **kw):
            before_build(SourceArtifact(manifest, '', 'bundle.tar.gz', '', 'b'*64, '2.0.0'))
            pytest.fail('identity refusal must precede build')
        monkeypatch.setattr(rd, 'build_source', build)
    run.store.write(entries)
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'refused' and why in result['reason']
    assert 'sudo boxmunge-server plugin' in result['reason']
    if change == 'host':
        assert 'After reviewing the bundle, root can accept the change with: sudo boxmunge-server plugin install' in result['reason']
    assert backend.running == OLD


@pytest.mark.parametrize('change,why', [
    ('name', 'Plugin source manifest name differs from the installed plugin name.'),
    ('project-name', 'Plugin name differs from its project.'),
    ('invalid-role', 'plugin.role must be ui, assistant or service.'),
    ('role', 'Manifest plugin.role differs from the installed role.'),
    ('another-bundle', 'Plugin source manifest name differs from the installed plugin name.')])
def test_source_identity_refusals_name_the_right_root_step(runner, source_build, tree, monkeypatch, change, why):
    import yaml
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_spool import Spool

    run, backend = runner
    source, builds = source_build
    manifest = copy.deepcopy(MANIFEST)
    bundle = 'bundle.tar.gz'
    if change in ('name', 'another-bundle'):
        manifest['project'] = manifest['plugin']['name'] = 'another'
        if change == 'another-bundle':
            bundle = 'another.tar.gz'
    elif change == 'project-name':
        manifest['plugin']['name'] = 'another'
    else:
        manifest['plugin']['role'] = 'invalid' if change == 'invalid-role' else 'service'
    (tree / 'manifest.yml').write_text(yaml.safe_dump(manifest))
    monkeypatch.setattr(rd, 'build_source', source.build_source)
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda p: run.store.read())
    monkeypatch.setattr(source, '_fetch', lambda p, spec, staging: (tree, bundle, '', 'b' * 64))
    monkeypatch.setattr(rd, 'scan_gate', lambda *a: pytest.fail('identity refusal must precede scan'))
    run.spool = Spool(run.paths, owner=os.getuid())
    run.spool.initialize()
    before = run.store.entries()

    result = run.run_request({**REQUEST, 'bundle': bundle}, os.getuid())

    assert result['status'] == 'refused' and why in result['reason']
    reason = result['reason']
    assert '..' not in reason and 'Root command:' not in reason
    if change in ('name', 'another-bundle'):
        assert f'--source {bundle}' not in reason
        assert reason.endswith(
            ". The bundle's manifest names a different plugin than the installed dashboard. Fix the manifest "
            "name, or remove dashboard and install the bundle as its own plugin: "
            "sudo boxmunge-server plugin remove dashboard; then sudo boxmunge-server plugin install --source "
            "<the source you intend to run (the refused bundle only after you have reviewed it)>")
    elif change == 'role':
        assert reason.endswith(
            '. After reviewing the bundle, root can accept the change with: '
            f'sudo boxmunge-server plugin install --source {bundle} --host ui.example.com')
    else:
        assert 'Root can reinstall the recorded source: sudo boxmunge-server plugin install' in reason
    assert 'fix the source and retry' not in result['reason']
    assert run.spool.result(REQUEST['id']) == result
    assert not builds and backend.running == OLD
    assert run.store.entries() == before
    assert not run.intent_path.exists() and not run.ready_path.exists()


def test_swap_success_retains_one_previous(runner):
    run, backend = runner
    result = run.run_request(REQUEST, os.getuid())
    entry = run.store.entries()['dashboard']
    assert result['status'] == 'deployed' and backend.running == NEW
    assert entry['release']['previous']['image_id'] == OLD
    assert entry['release']['previous']['previous'] is None
    assert entry['release']['nonce'] == NONCE and entry['revision'] != 'revision-before'
    assert entry['host'] == 'ui.example.com' and entry['all'] == 'observe'
    assert not os.path.lexists(run.intent_path)


def test_failed_start_restores_previous(runner):
    run, backend = runner
    backend.fail = True
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'rolled_back' and 'unhealthy' in result['reason']
    assert backend.running == OLD and run.store.entries()['dashboard']['release']['image_id'] == OLD


def test_no_auto_rollback_onto_refused_previous_stays_503(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    backend.fail = True
    def scan(p, name, image):
        if image == OLD:
            raise ValueError('previous image refused by scan')
    monkeypatch.setattr(rd, 'scan_gate', scan)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'failed' and 'previous image refused' in result['reason']
    assert backend.held and backend.running is None
    assert run.store.entries()['dashboard']['phase'] == 'failed'


def test_scan_before_swap(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    monkeypatch.setattr(rd, 'scan_gate', lambda *a: (_ for _ in ()).throw(ValueError('refused by scan')))
    assert run.run_request(REQUEST, os.getuid())['status'] == 'refused'
    assert backend.running == OLD and not os.path.lexists(run.intent_path)


@pytest.mark.parametrize('point', ['after_intent', 'after_registration', 'after_compose', 'before_commit'])
def test_journalled_swap_reconciles_after_crash(runner, point):
    run, backend = runner
    class Crash(BaseException):
        pass
    def fault(step):
        if step == point:
            raise Crash()
    run.fault = fault
    with pytest.raises(Crash):
        run.run_request(REQUEST, os.getuid())
    assert os.path.lexists(run.intent_path)
    run.fault = lambda step: None
    result = run.reconcile()
    assert result['status'] == ('rolled_back' if point == 'after_intent' else 'deployed')
    assert backend.running == (OLD if point == 'after_intent' else NEW)
    assert not os.path.lexists(run.intent_path)
    assert run.reconcile() is None


@pytest.mark.parametrize('previous', [False, True])
def test_explicit_rollback(runner, previous):
    run, backend = runner
    if previous:
        run.run_request(REQUEST, os.getuid())
    result = run.run_request({**REQUEST, 'id': 'b'*16, 'action': 'rollback'}, os.getuid())
    assert result['status'] == ('deployed' if previous else 'refused')
    assert backend.running == OLD


def test_source_build_does_not_hold_project_lock(paths, source_build, monkeypatch):
    from boxmunge import plugin_source
    from boxmunge.fileutil import project_lock
    source, calls = source_build
    locks = []
    @contextmanager
    def tracked(name, p):
        locks.append('project')
        try:
            with project_lock(name, p):
                yield
        finally:
            locks.pop()
    monkeypatch.setattr(plugin_source, 'project_lock', tracked)
    original = plugin_source._build
    def build(*a, **kw):
        assert not locks
        return original(*a, **kw)
    monkeypatch.setattr(plugin_source, '_build', build)
    plugin_source.build_source(paths, 'dashboard', {'bundle': 'bundle.tar.gz'}, lock_during_build=False)
    assert calls


def test_spool_modes_and_consumed_exactly_once(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    for path, mode in [(paths.plugin_requests, 0o755), (spool.queue, 0o1730),
                       (spool.results, 0o750), (spool.processing, 0o700), (spool.staging, 0o1730)]:
        assert stat.S_IMODE(path.stat().st_mode) == mode
        assert path.stat().st_uid == os.getuid()
    spool.submit(REQUEST)
    assert stat.S_IMODE((spool.queue / (REQUEST['id'] + '.json')).stat().st_mode) == 0o600
    claims = list(spool.claims())
    assert len(claims) == 1 and claims[0][1] == REQUEST and not list(spool.claims())
    spool.finish(REQUEST['id'], {'plugin': 'dashboard', 'status': 'deployed', 'reason': 'ready'})
    assert spool.result(REQUEST['id'])['status'] == 'deployed'
    assert stat.S_IMODE((spool.results / (REQUEST['id'] + '.result.json')).stat().st_mode) == 0o640


@pytest.mark.parametrize('kind', ['oversize', 'duplicate', 'symlink', 'fifo', 'directory', 'bad-name', 'mismatch'])
def test_spool_refuses_untrusted_files_and_writes_result(paths, kind):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    name = REQUEST['id'] + '.json'
    target = spool.queue / name
    if kind == 'symlink':
        target.symlink_to(paths.config / 'secret')
    elif kind == 'fifo':
        os.mkfifo(target)
    elif kind == 'directory':
        target.mkdir()
    elif kind == 'bad-name':
        target = spool.queue / 'wrong.json'
        target.write_text(json.dumps(REQUEST))
    else:
        target.write_bytes(b'x'*4097 if kind == 'oversize' else
                          b'{"v":1,"v":1}' if kind == 'duplicate' else
                          json.dumps({**REQUEST, 'id': 'b'*16}).encode())
    assert list(spool.claims()) == []
    assert not target.exists() and not target.is_symlink()
    results = list(spool.results.glob('*.result.json'))
    if kind == 'bad-name':
        assert not results and spool.malformed_count == 1
    else:
        assert len(results) == 1 and json.loads(results[0].read_text())['status'] == 'refused'


@pytest.mark.parametrize('field,value', [('nonce', 'z'*32), ('nonce', 'f'*31), ('nonce', 42), ('manifest_host', '../x')])
def test_release_validates_nonce_and_manifest_host(field, value):
    from boxmunge.plugin_manifest import validate_release
    record = release()
    record[field] = value
    with pytest.raises(ValueError):
        validate_release(record)


@pytest.mark.parametrize('field', ['nonce', 'source', 'path', 'role', 'manifest_host', 'previous'])
def test_previous_release_cannot_change_identity_or_keep_history(field):
    from boxmunge.plugin_manifest import validate_release
    record = release(NEW)
    record['previous'] = release()
    record['previous'][field] = release() if field == 'previous' else 'different'
    with pytest.raises(ValueError):
        validate_release(record)


@pytest.mark.parametrize('kind', ['symlink', 'fifo', 'directory', 'oversize', 'hardlink'])
@pytest.mark.parametrize('reader', ['result', 'progress', 'last_result', 'cancel', 'interrupted'])
def test_spool_readers_refuse_nonregular_or_unbounded_files(paths, tmp_path, kind, reader):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    suffix = '.json' if reader in ('cancel', 'interrupted') else '.progress.json' if reader == 'progress' else '.result.json'
    directory = spool.processing if reader == 'interrupted' else spool.queue if reader == 'cancel' else spool.results
    target = directory / (REQUEST['id'] + suffix)
    if kind == 'symlink':
        target.symlink_to(tmp_path / 'absent')
    elif kind == 'fifo':
        os.mkfifo(target)
    elif kind == 'directory':
        target.mkdir()
    elif kind == 'hardlink':
        other = tmp_path / 'file'
        other.write_text('{}')
        os.link(other, target)
    else:
        target.write_bytes(b'x'*17000)
    if reader == 'last_result':
        (spool.results / 'dashboard.latest.json').write_text(json.dumps({'id': REQUEST['id']}))
    if reader == 'interrupted':
        spool.interrupted()
        assert spool.result(REQUEST['id'])['status'] == 'failed' and not os.path.lexists(target)
    elif reader == 'cancel':
        spool.cancel('dashboard')
        assert os.path.lexists(target)
    else:
        with pytest.raises((ValueError, OSError)):
            getattr(spool, reader)('dashboard' if reader == 'last_result' else REQUEST['id'])


def test_duplicate_request_id_never_executes_again(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    spool.submit(REQUEST)
    assert len(list(spool.claims())) == 1
    spool.finish(REQUEST['id'], {'plugin': 'dashboard', 'status': 'deployed', 'reason': 'first'})
    spool.submit(REQUEST)
    assert list(spool.claims()) == []
    assert spool.result(REQUEST['id'])['reason'] == 'first'


def test_crash_after_claim_reports_failed_without_executing(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    (spool.processing / (REQUEST['id'] + '.json')).write_text(json.dumps(REQUEST))
    spool.interrupted()
    assert spool.result(REQUEST['id'])['status'] == 'failed'
    assert spool.last_result('dashboard')['status'] == 'failed'
    assert not list(spool.processing.iterdir())


def test_runner_does_not_hold_any_registration_lock_during_actual_build(runner, source_build, monkeypatch):
    from boxmunge import plugin_redeploy as rd, plugin_source
    run, backend = runner
    source, calls = source_build
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda p: run.store.read())
    held = []
    from boxmunge.fileutil import exclusive_lock, project_lock
    @contextmanager
    def plugins(path):
        with exclusive_lock(path):
            held.append('plugins')
            try:
                yield
            finally:
                held.pop()
    @contextmanager
    def project(name, paths):
        with project_lock(name, paths):
            held.append('project')
            try:
                yield
            finally:
                held.pop()
    def build(*a, **kw):
        assert not held
        calls.append('built without locks')
        # The independent root lock can also be taken while building.
        from boxmunge.lock_file import open_root_lock
        import fcntl
        fd = open_root_lock(run.paths, run.paths.upgrade_lock)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
        return NEW
    monkeypatch.setattr(rd, 'build_source', source.build_source)
    monkeypatch.setattr(rd, 'exclusive_lock', plugins)
    monkeypatch.setattr(rd, 'project_lock', project)
    monkeypatch.setattr(plugin_source, 'project_lock', project)
    monkeypatch.setattr(plugin_source, '_build', build)
    result = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert result['status'] == 'deployed' and 'built without locks' in calls, result


@pytest.mark.parametrize('bad', ['missing', 'scan'])
def test_previous_missing_or_refused_during_explicit_rollback(runner, monkeypatch, bad):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    run.run_request(REQUEST, os.getuid())
    if bad == 'missing':
        backend.missing.add(OLD)
    else:
        def scan(p, name, image):
            if image == OLD:
                raise ValueError('refused previous image')
        monkeypatch.setattr(rd, 'scan_gate', scan)
    result = run.run_request({**REQUEST, 'action': 'rollback'}, os.getuid())
    assert result['status'] in ('refused', 'rolled_back') and backend.running == NEW


def test_reconcile_never_overwrites_later_root_decisions(runner):
    run, backend = runner
    class Crash(BaseException):
        pass
    run.fault = lambda step: (_ for _ in ()).throw(Crash()) if step == 'after_registration' else None
    with pytest.raises(Crash):
        run.run_request(REQUEST, os.getuid())
    entries = run.store.entries()
    entries['dashboard']['revision'] = 'root-changed-grants'
    entries['dashboard']['host'] = 'root.example.com'
    run.store.write(entries)
    result = run.reconcile()
    assert result['status'] == 'failed'
    assert run.store.entries()['dashboard']['host'] == 'root.example.com'
    assert backend.running == OLD



def test_status_uses_the_latest_result_including_cancelled_requests(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    spool.finish('a'*16, {'plugin': 'dashboard', 'status': 'deployed', 'reason': 'old', 'finished': '2020-01-01'})
    spool.submit({**REQUEST, 'id': 'b'*16})
    spool.submit({**REQUEST, 'id': 'c'*16, 'plugin': 'another'})
    spool.cancel('dashboard')
    assert spool.last_result('dashboard')['status'] == 'refused'
    assert [p.name for p in spool.queue.iterdir()] == ['c'*16 + '.json']
