# SPDX-License-Identifier: Apache-2.0
"""Durable outcomes, bounded coordination and root-owned request resources."""
import json
import os
import time
from types import SimpleNamespace

import pytest

from tests.test_plugin_redeploy import REQUEST, OLD, NEW, release, runner as runner_fixture

runner = runner_fixture


def attach(run):
    from boxmunge.plugin_spool import Spool
    spool = Spool(run.paths, owner=os.getuid())
    spool.initialize()
    run.spool = spool
    return spool


def test_prune_exception_preserves_deployment_and_retries(runner, monkeypatch):
    run, backend = runner
    spool = attach(run)
    monkeypatch.setattr(run, 'prune', lambda *a: (_ for _ in ()).throw(ValueError('busy Docker')))
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'deployed'
    assert 'pruning old images failed; will retry' in result['reason']
    assert run.cleanup_path.exists() and not run.intent_path.exists()
    before = spool.result(REQUEST['id'])
    calls = []
    monkeypatch.setattr(run, 'prune', lambda *a: calls.append(a))
    run.reconcile()
    assert calls and not run.cleanup_path.exists() and backend.running == NEW
    assert spool.result(REQUEST['id']) == before


def test_crash_inside_restore_has_no_published_result(runner):
    run, backend = runner
    spool = attach(run)
    backend.fail = True
    class Crash(BaseException):
        pass
    def fault(step):
        if step == 'after_restore_intent':
            raise Crash()
    run.fault = fault
    with pytest.raises(Crash):
        run.run_request(REQUEST, os.getuid())
    assert spool.result(REQUEST['id']) is None
    assert json.loads(run.intent_path.read_text())['direction'] == 'restore'
    run.fault = lambda step: None
    assert run.reconcile()['status'] == 'rolled_back'
    assert backend.running == OLD


def test_labelled_project_image_is_not_owned(paths, monkeypatch):
    from boxmunge import plugin_images as images
    calls = []
    foreign = 'sha256:' + 'f'*64
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stderr='', stdout=foreign if 'label=boxmunge.plugin=dashboard' in argv else '')
    monkeypatch.setattr(images, 'run', docker)
    images.prune_images(paths, 'dashboard', release(), remove=True)
    assert not any('rm' in a and a[-1] == foreign for a in calls)


@pytest.mark.parametrize('message,raises', [('Cannot connect to the Docker daemon', True), ('No such image: gone', False), ('image is being used by running container abc', False)])
def test_remove_distinguishes_absent_unreachable_and_in_use(monkeypatch, capsys, message, raises):
    from boxmunge import plugin_images as images
    monkeypatch.setattr(images, 'run', lambda *a, **kw: SimpleNamespace(returncode=1, stdout='', stderr=message))
    if raises:
        with pytest.raises(ValueError, match='retry'):
            images._remove('image', OLD)
    else:
        images._remove('image', OLD)
        if 'used' in message:
            assert 'in use' in capsys.readouterr().err


def test_spool_uses_protected_parent_and_deploy_modes(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    assert paths.plugin_requests == paths.root / 'spool/plugin-requests'
    spool.initialize()
    for path, mode in [(spool.base.parent, 0o755), (spool.queue, 0o1730), (spool.staging, 0o1730), (spool.results, 0o750), (spool.base / 'rejected', 0o700)]:
        assert path.stat().st_mode & 0o7777 == mode
    spool.finish(REQUEST['id'], {'plugin': 'dashboard', 'status': 'deployed'})
    assert (spool.results / (REQUEST['id'] + '.result.json')).stat().st_mode & 0o777 == 0o640


def test_cancel_reports_unusable_spool(paths, monkeypatch):
    from boxmunge import plugin_redeploy as rd, plugin_images, project_builder
    monkeypatch.setattr(plugin_images, 'prune_images', lambda *a, **kw: None)
    monkeypatch.setattr(project_builder, 'remove', lambda *a: None)
    from boxmunge.plugin_spool import Spool
    monkeypatch.setattr(rd, 'Spool', lambda p, **kw: Spool(p, owner=os.getuid(), **kw))
    with pytest.raises((OSError, ValueError), match='spool|plugin-requests'):
        rd.remove_source_resources(paths, 'dashboard', release())


def test_upgrade_busy_keeps_claim_and_progress_then_resumes(runner, monkeypatch):
    import fcntl
    from boxmunge.lock_file import open_root_lock
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    spool = attach(run)
    spool.submit(REQUEST)
    fd = open_root_lock(run.paths, run.paths.upgrade_lock)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rd.drain_queue(run.paths, run, spool, {os.getuid()})
        assert spool.result(REQUEST['id']) is None
        assert (spool.processing / (REQUEST['id'] + '.json')).exists()
        assert spool.progress(REQUEST['id']) == 'waiting for an upgrade to finish'
        assert backend.running == OLD
    finally:
        os.close(fd)
    monkeypatch.setattr(rd, 'build_source', lambda *a, **kw: pytest.fail('must reuse prepared target'))
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert spool.result(REQUEST['id'])['status'] == 'deployed'


def test_busy_runner_blocks_docker_patch():
    from boxmunge.docker_patch import BUSY_UNITS
    assert 'boxmunge-plugin-runner.service' in BUSY_UNITS


def test_reconciliation_retries_inside_one_run(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    spool = attach(run)
    run.intent_path.parent.mkdir(exist_ok=True, mode=0o700)
    run.intent_path.write_text('{}')
    attempts, delays = [], []
    def fail():
        attempts.append(1)
        raise ValueError('Docker unreachable')
    monkeypatch.setattr(run, 'reconcile', fail)
    monkeypatch.setattr(rd.time, 'sleep', delays.append)
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert 3 <= len(attempts) <= 6 and 90 <= sum(delays) <= 130
    assert run.intent_path.exists()


def test_published_result_is_final_and_correction_has_own_id(runner):
    run, backend = runner
    spool = attach(run)
    first = run.result(REQUEST, os.getuid(), 'failed', 'published failure')
    second = run.result(REQUEST, os.getuid(), 'deployed', 'later reconciliation')
    assert spool.result(REQUEST['id']) == first
    assert second['id'] != first['id'] and second['follow_up_to'] == first['id']
    assert spool.last_result('dashboard')['id'] == second['id']


def test_results_expire_and_status_uses_index(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    spool.finish(REQUEST['id'], {'plugin': 'dashboard', 'status': 'deployed'})
    spool.progress(REQUEST['id'], 'built')
    for path in spool.results.iterdir():
        os.utime(path, (time.time() - 31*86400,)*2)
    spool.expire()
    assert spool.result(REQUEST['id']) is None and spool.progress(REQUEST['id']) is None
    spool.finish('b'*16, {'plugin': 'dashboard', 'status': 'deployed'})
    monkeypatch.setattr(os, 'listdir', lambda *a: pytest.fail('status must not scan'))
    assert spool.last_result('dashboard')['id'] == 'b'*16


@pytest.mark.parametrize('kind', ['deep', 'refilled', 'unremovable'])
def test_bad_directory_is_quarantined_and_next_request_runs(paths, monkeypatch, kind):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    bad = spool.queue / ('0'*16 + '.json')
    bad.mkdir()
    if kind == 'deep':
        fd = os.open(bad, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for _ in range(270):
                os.mkdir('d', dir_fd=fd)
                child = os.open('d', os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                os.close(fd)
                fd = child
        finally:
            os.close(fd)
    else:
        (bad / 'keep').touch()
    held = os.open(bad, os.O_RDONLY | os.O_DIRECTORY)
    if kind == 'unremovable':
        os.close(held)
        (bad / 'keep').unlink()
        bad.rmdir()
        bad.write_text('bad JSON')
        held = None
        real_unlink = os.unlink
        def unlink(name, *a, **kw):
            if name == bad.name:
                raise PermissionError('cannot unlink this entry')
            return real_unlink(name, *a, **kw)
        monkeypatch.setattr(os, 'unlink', unlink)
    spool.submit(REQUEST)
    # plugin_spool imports its retention module lazily, and that module binds
    # rmtree_beneath at import: import it before the patch so a worker's first
    # import cannot keep the failing stand-in for later tests.
    import boxmunge.plugin_spool_retention as retention
    fail = lambda *a: (_ for _ in ()).throw(OSError('cannot delete'))
    monkeypatch.setattr('boxmunge.fs_tree.rmtree_beneath', fail)
    monkeypatch.setattr(retention, 'rmtree_beneath', fail)
    try:
        assert [r[0] for r in spool.claims()] == [REQUEST['id']]
        assert spool.result('0'*16)['status'] == 'refused'
        rejected = list((spool.base / 'rejected').iterdir())
        assert rejected
        if kind == 'refilled':
            # A submitter can retain this descriptor after the root rename.
            fd = os.open('refilled', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=held)
            os.close(fd)
            assert (rejected[0] / 'refilled').exists()
    finally:
        if held is not None:
            os.close(held)


def test_cancel_is_serialized_and_logged(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    from boxmunge import plugin_runner_lock as lock_file
    events, locks = [], []
    spool = Spool(paths, owner=os.getuid(), on_result=events.append)
    spool.initialize()
    spool.submit(REQUEST)
    real = lock_file.open_root_lock
    def opened(p, path):
        locks.append(path)
        return real(p, path)
    monkeypatch.setattr(lock_file, 'open_root_lock', opened)
    spool.cancel('dashboard')
    assert paths.upgrade_root / 'plugin-runner.lock' in locks
    assert events and events[-1]['reason'].startswith('Plugin removed')


@pytest.mark.parametrize('failure,advice', [('another plugin build is running', 'wait and retry'), ('rate limit', 'wait and retry'), ('build failed', 'fix the source')])
def test_operational_refusals_do_not_suggest_reinstall(runner, monkeypatch, failure, advice):
    from boxmunge import plugin_redeploy as rd
    run, _ = runner
    monkeypatch.setattr(rd, 'build_source', lambda *a, **kw: (_ for _ in ()).throw(ValueError(failure)))
    reason = run.run_request(REQUEST, os.getuid())['reason']
    assert 'Root command:' not in reason and advice in reason.lower()


def test_unregistered_refusal_has_no_install_hint(runner):
    run, _ = runner
    run.store.write({})
    assert 'install' not in run.run_request(REQUEST, os.getuid())['reason'].replace('not installed', '')


def test_bundle_selector_records_used_file_and_hash(runner):
    run, _ = runner
    result = run.run_request({**REQUEST, 'bundle': 'next.tar.gz'}, os.getuid())
    assert result['status'] == 'deployed'
    record = run.store.entries()['dashboard']['release']
    assert record['selector'] == {'bundle': 'next.tar.gz', 'sha256': 'e'*64}
    assert run._spec(REQUEST, {'release': record}) == {'bundle': 'next.tar.gz'}


def test_implicit_bundle_hash_mismatch_requires_explicit_bundle(runner):
    run, backend = runner
    entries = run.store.entries()
    entries['dashboard']['release']['commit_or_sha256'] = 'b'*64
    run.store.write(entries)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and '--bundle' in result['reason'] and backend.running == OLD


def test_held_result_and_later_requests_name_recovery_command(runner):
    run, backend = runner
    backend.fail = True
    backend.missing.add(OLD)
    first = run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())
    assert first['status'] == 'failed' and 'sudo boxmunge-server plugin install --source' in first['reason']
    second = run.run_request({**REQUEST, 'id': 'b'*16}, os.getuid())
    assert second['status'] == 'refused' and 'sudo boxmunge-server plugin install --source' in second['reason']


def test_runner_does_not_hold_upgrade_lock_during_build(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from contextlib import contextmanager
    run, _ = runner
    held, calls = [], []
    @contextmanager
    def upgrade(paths):
        calls.append(paths.upgrade_lock)
        held.append(paths.upgrade_lock)
        try:
            yield
        finally:
            held.pop()
    original, swap = rd.build_source, run.swap
    def build(*a, **kw):
        assert not held
        return original(*a, **kw)
    def swapping(*a):
        assert held == [run.paths.upgrade_lock]
        return swap(*a)
    monkeypatch.setattr(rd, 'upgrade_section', upgrade)
    monkeypatch.setattr(rd, 'build_source', build)
    monkeypatch.setattr(run, 'swap', swapping)
    assert run.run_request({**REQUEST, 'bundle': 'bundle.tar.gz'}, os.getuid())['status'] == 'deployed'
    assert calls == [run.paths.upgrade_lock]


def test_stale_upgrade_claim_is_refused_without_rebuild(runner, monkeypatch):
    import fcntl
    from boxmunge import plugin_redeploy as rd
    from boxmunge.lock_file import open_root_lock
    run, _ = runner
    spool = attach(run)
    spool.submit({**REQUEST, 'bundle': 'bundle.tar.gz'})
    fd = open_root_lock(run.paths, run.paths.upgrade_lock)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rd.drain_queue(run.paths, run, spool, {os.getuid()})
    finally:
        os.close(fd)
    doc = json.loads(run.ready_path.read_text())
    doc['claimed_at'] -= 1801
    run.ready_path.write_text(json.dumps(doc))
    monkeypatch.setattr(rd, 'build_source', lambda *a, **kw: pytest.fail('stale claim cannot build'))
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert 'older than 30 minutes' in spool.result(REQUEST['id'])['reason']


@pytest.mark.parametrize('state,queued,stale,status', [('failed', True, False, 'error'), ('inactive', True, False, 'error'), ('active', True, True, 'warn'), ('active', False, False, 'ok')])
def test_runner_health(paths, state, queued, stale, status):
    from boxmunge.health_checks.plugin_runner import check_plugin_runner, PATH_UNIT, FIX
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    if queued:
        spool.submit(REQUEST)
    if stale:
        record = spool.processing / ('b'*16 + '.json')
        record.write_text(json.dumps(REQUEST))
        os.utime(record, (time.time() - 1900,)*2)
    result = check_plugin_runner(paths, show=lambda: {PATH_UNIT: {'ActiveState': state}})
    assert result.status == status
    if status != 'ok':
        assert FIX in result.detail


@pytest.mark.parametrize('location', ['old', 'parent', 'base', 'queue'])
def test_setup_quarantines_unexpected_entries(paths, monkeypatch, capsys, location):
    from boxmunge.plugin_spool import Spool
    from boxmunge.plugin_spool_setup import prepare_spool
    spool = Spool(paths, owner=os.getuid())
    parent = paths.root / 'spool'
    target = {'old': paths.state / 'plugin-requests', 'parent': parent, 'base': spool.base, 'queue': spool.queue}[location]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.symlink_to(paths.config)
    prepare_spool(spool)
    assert not target.is_symlink() and spool.queue.is_dir()
    assert list(target.parent.glob(target.name + '.rejected-*'))
    assert 'moved' in capsys.readouterr().err


def test_nonroot_submit_modes_and_descriptor_branch(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    real_open = os.open
    opens = []
    # The host executes the calls as the fixture owner, while the submit path
    # selects its deploy branch. macOS lacks O_PATH, so model its descriptor.
    fake_path = 1 << 29
    monkeypatch.setattr(os, 'O_PATH', getattr(os, 'O_PATH', fake_path), raising=False)
    def opened(path, flags, *a, **kw):
        opens.append(flags)
        return real_open(path, flags & ~fake_path, *a, **kw)
    monkeypatch.setattr(os, 'open', opened)
    monkeypatch.setattr(os, 'geteuid', lambda: spool.owner + 1)
    spool.submit(REQUEST)
    assert any(f & os.O_PATH for f in opens)
    assert (spool.queue / (REQUEST['id'] + '.json')).exists()
    assert spool.queue.stat().st_mode & 0o7777 == 0o1730


@pytest.mark.parametrize('restart', [False, True])
def test_no_healthcheck_requires_stable_settle(monkeypatch, restart):
    from boxmunge import plugin_backend as pb, docker_containers
    now = [0]
    container = SimpleNamespace(name='ui-1', service='ui', oneoff=False, running=True, image_id=NEW, health=None)
    monkeypatch.setattr(pb.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(pb.time, 'sleep', lambda s: now.__setitem__(0, now[0]+s))
    monkeypatch.setattr(docker_containers, 'project_containers', lambda n: [container])
    def stamp(name):
        return ('ui-1', 'start-2' if restart and now[0] >= 5 else 'start-1', 1 if restart and now[0] >= 5 else 0)
    monkeypatch.setattr(pb, 'container_start_stamp', stamp, raising=False)
    obj = object.__new__(pb.DockerPluginBackend)
    if restart:
        with pytest.raises(ValueError, match='restart'):
            obj.wait_healthy('dashboard', NEW)
    else:
        obj.wait_healthy('dashboard', NEW)
        assert now[0] >= 30


def test_missing_recorded_bundle_names_explicit_selector(runner, monkeypatch):
    import subprocess
    from boxmunge import plugin_redeploy as rd
    run, _ = runner
    def build(*a, **kw):
        raise subprocess.CalledProcessError(1, ['extract'], stderr='FileNotFoundError: No such file or directory: bundle.tar.gz')
    monkeypatch.setattr(rd, 'build_source', build)
    reason = run.run_request(REQUEST, os.getuid())['reason']
    assert 'Recorded bundle bundle.tar.gz is absent' in reason and '--bundle' in reason


def test_cancel_also_refuses_prepared_claim(runner, monkeypatch):
    import fcntl
    from boxmunge import plugin_redeploy as rd
    from boxmunge.lock_file import open_root_lock
    run, _ = runner
    spool = attach(run)
    spool.submit(REQUEST)
    fd = open_root_lock(run.paths, run.paths.upgrade_lock)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        rd.drain_queue(run.paths, run, spool, {os.getuid()})
    finally:
        os.close(fd)
    spool.cancel('dashboard')
    assert not run.ready_path.exists() and not list(spool.processing.iterdir())
    assert spool.result(REQUEST['id'])['reason'].startswith('Plugin removed')


def test_old_claim_is_refused_with_age(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    claim = spool.processing / (REQUEST['id'] + '.json')
    claim.write_text(json.dumps(REQUEST))
    os.utime(claim, (time.time()-1801,)*2)
    spool.interrupted()
    assert spool.result(REQUEST['id'])['status'] == 'refused'
    assert '30 minutes' in spool.result(REQUEST['id'])['reason']


def test_ordinary_restore_failure_publishes_nothing_until_reconciled(runner, monkeypatch):
    run, backend = runner
    spool = attach(run)
    backend.fail = True
    backend.missing.add(OLD)
    original = backend.withdraw
    monkeypatch.setattr(backend, 'withdraw', lambda *a: (_ for _ in ()).throw(ValueError('Docker down')))
    assert run.run_request(REQUEST, os.getuid()) is None
    assert run.intent_path.exists() and spool.result(REQUEST['id']) is None
    monkeypatch.setattr(backend, 'withdraw', original)
    result = run.reconcile()
    assert result['status'] == 'failed' and 'Root command:' in result['reason']


def test_cancel_wait_is_bounded(paths, monkeypatch):
    import fcntl
    from boxmunge.plugin_runner_lock import runner_lock
    from boxmunge.lock_file import open_root_lock
    from boxmunge import plugin_runner_lock as locks
    now = [0]
    monkeypatch.setattr(locks.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(locks.time, 'sleep', lambda n: now.__setitem__(0, now[0]+n))
    fd = open_root_lock(paths, paths.upgrade_root / 'plugin-runner.lock')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(ValueError, match='retry in a few minutes'):
            with runner_lock(paths, timeout=1):
                pytest.fail('cannot take a held runner lock')
        assert now[0] <= 1.2
    finally:
        os.close(fd)


def test_unmovable_queue_entry_does_not_block_later_request(paths, monkeypatch):
    from boxmunge import plugin_spool as ps
    spool = ps.Spool(paths, owner=os.getuid())
    spool.initialize()
    bad = '0'*16 + '.json'
    (spool.queue / bad).write_text('bad')
    spool.submit(REQUEST)
    real = ps.rename_noreplace
    def move(parent, name, *a, **kw):
        if name == bad:
            raise PermissionError('unmovable entry')
        return real(parent, name, *a, **kw)
    monkeypatch.setattr(ps, 'rename_noreplace', move)
    assert [row[0] for row in spool.claims()] == [REQUEST['id']]
    assert spool.result('0'*16)['status'] == 'refused'


def test_runner_waits_outside_locks_before_path_retrigger(paths, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_spool import Spool
    from boxmunge.lock_file import open_root_lock
    import fcntl
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    monkeypatch.setattr(rd, 'Spool', lambda *a, **kw: spool)
    actual_uid = os.geteuid()
    def drain(*a):
        monkeypatch.setattr(os, 'geteuid', lambda: actual_uid)
        return True
    monkeypatch.setattr(rd, 'drain_queue', drain)
    swept = []
    def sweep(paths):
        swept.append(paths)
        monkeypatch.setattr(os, 'geteuid', lambda: actual_uid)
    monkeypatch.setattr('boxmunge.plugin_scratch.sweep_startup', sweep)
    monkeypatch.setattr(spool, 'initialize', lambda: None)
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr('boxmunge.as_deploy.deploy_account', lambda: SimpleNamespace(pw_uid=os.getuid()))
    slept = []
    def sleep(delay):
        slept.append(delay)
        for path in (paths.upgrade_lock, paths.upgrade_root / 'plugin-runner.lock'):
            fd = open_root_lock(paths, path)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
    monkeypatch.setattr(rd.time, 'sleep', sleep)
    assert rd.run_runner(paths) == 0 and slept == [35] and swept == [paths]


def test_in_use_root_tag_is_skipped_and_reported(monkeypatch, capsys):
    from boxmunge import plugin_images as images
    from boxmunge.platform_names import plugin_image_tag
    monkeypatch.setattr(images, 'run', lambda *a, **kw: SimpleNamespace(returncode=1, stdout='', stderr='conflict: container abc is using its referenced image'))
    images._remove('image', plugin_image_tag('dashboard', OLD))
    assert 'in use' in capsys.readouterr().err


def test_status_refuses_an_index_for_another_plugin(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    spool.finish(REQUEST['id'], {'plugin': 'another', 'status': 'deployed'})
    (spool.results / 'dashboard.latest.json').write_text(json.dumps({'id': REQUEST['id']}))
    with pytest.raises(ValueError, match='plugin'):
        spool.last_result('dashboard')


def test_cleanup_after_new_root_registration_prunes_using_current_pins(runner, monkeypatch):
    run, _ = runner
    spool = attach(run)
    monkeypatch.setattr(run, 'prune', lambda *a: (_ for _ in ()).throw(ValueError('Docker down')))
    original = run.run_request(REQUEST, os.getuid())
    assert original['status'] == 'deployed' and run.cleanup_path.exists()
    entries = run.store.entries()
    entries['dashboard']['revision'] = 'new-root-decision'
    entries['dashboard']['host'] = 'new.example.com'
    run.store.write(entries)
    calls = []
    monkeypatch.setattr(run, 'prune', lambda *a: calls.append(a))
    run.reconcile()
    assert calls and calls[0][1] == entries['dashboard']['release']
    assert not run.cleanup_path.exists()
    assert spool.result(REQUEST['id']) == original


def test_cleanup_keeps_retired_root_id_without_recorded_discovery(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd, plugin_images as images
    run, _ = runner
    retired = 'sha256:' + 'f'*64
    entries = run.store.entries()
    entries['dashboard']['release']['previous'] = release(retired)
    run.store.write(entries)
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr(images, 'run', docker)
    monkeypatch.setattr(rd, 'prune_images', images.prune_images)
    assert run.run_request(REQUEST, os.getuid())['status'] == 'deployed'
    assert not any('rm' in a and a[-1] == retired for a in calls)
    assert not any('rm' in a and a[-1] in (OLD, NEW) for a in calls)


def test_recovery_command_uses_recorded_bundle_selector(runner):
    from boxmunge.redeploy_hint import plugin_install_command
    run, _ = runner
    assert run.run_request({**REQUEST, 'bundle': 'next.tar.gz'}, os.getuid())['status'] == 'deployed'
    hint = plugin_install_command(run.store.entries()['dashboard'], 'dashboard')
    assert '--source next.tar.gz' in hint
