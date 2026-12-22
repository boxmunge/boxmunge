# SPDX-License-Identifier: Apache-2.0
"""Runner admission, bounded spool state and explicit scan status."""
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_plugin_redeploy import REQUEST, OLD, NEW, release, runner as runner_fixture
from tests.test_plugin_redeploy_fixes import attach
from tests.test_plugin_lifecycle import manager as manager_fixture, install

runner = runner_fixture
manager = manager_fixture
from boxmunge.commands.security_scan_plugins import SCAN_NOTICE as NOTICE


def test_remove_takes_runner_before_registry_and_refuses_without_changes(manager, monkeypatch):
    from boxmunge import plugin_runner_lock as locks
    install(manager)
    before = manager.store.entries()
    calls = []
    @contextmanager
    def busy(paths, *, timeout=10, plugin=None):
        calls.append((timeout, plugin))
        assert manager.store.entries() == before
        raise ValueError(f'the plugin runner is busy with {plugin}; retry in a few minutes')
        yield
    monkeypatch.setattr(locks, 'runner_lock', busy)
    monkeypatch.setattr('boxmunge.plugin_lifecycle.exclusive_lock', lambda *a: pytest.fail('registry touched before runner lock'))
    with pytest.raises(ValueError, match='busy with dashboard; retry in a few minutes'):
        manager.remove('dashboard')
    assert calls == [(120, 'dashboard')] and manager.store.entries() == before


def test_runner_releases_serialization_during_backoff(runner, monkeypatch):
    import fcntl
    from boxmunge import plugin_redeploy as rd
    from boxmunge.lock_file import open_root_lock
    run, _ = runner
    spool = attach(run)
    run.intent_path.parent.mkdir(exist_ok=True, mode=0o700)
    run.intent_path.write_text('{}')
    monkeypatch.setattr(run, 'reconcile', lambda: (_ for _ in ()).throw(ValueError('Docker busy')))
    def sleep(delay):
        fd = open_root_lock(run.paths, run.paths.upgrade_root / 'plugin-runner.lock')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)
    monkeypatch.setattr(rd.time, 'sleep', sleep)
    assert rd.drain_queue(run.paths, run, spool, {os.getuid()})


def test_matching_foreign_images_and_containers_are_untouched(paths, monkeypatch):
    from boxmunge import plugin_images as images
    from boxmunge.platform_names import plugin_image_tag, plugin_retention_name
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        output = ''
        if argv[1:3] == ['image', 'ls']:
            output = f'{NEW} {plugin_image_tag("dashboard", NEW)}'
        if argv[1:3] == ['container', 'ls']:
            output = f'{plugin_retention_name("dashboard", NEW)} {NEW}'
        return SimpleNamespace(returncode=0, stderr='', stdout=output)
    monkeypatch.setattr(images, 'run', docker)
    images.prune_images(paths, 'dashboard', release(OLD))
    assert not any('rm' in a for a in calls)


def test_pruning_requires_record_and_discovery(paths, monkeypatch):
    from boxmunge import plugin_images as images
    from boxmunge.platform_names import plugin_image_tag
    images.record_image(paths, 'dashboard', NEW)
    ledger = paths.upgrade_root / 'plugin-images.json'
    assert ledger.stat().st_mode & 0o777 == 0o600
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stderr='', stdout=(f'{NEW} {plugin_image_tag("dashboard", NEW)}' if argv[1:3] == ['image', 'ls'] else ''))
    monkeypatch.setattr(images, 'run', docker)
    images.prune_images(paths, 'dashboard', release(OLD))
    assert any(a[-1] == NEW and 'rm' in a for a in calls)
    assert not any(a[1:3] == ['container', 'rm'] for a in calls)


def test_drain_caps_claims_and_summarizes_malformed_names(runner):
    from boxmunge import plugin_redeploy as rd
    run, _ = runner
    spool = attach(run)
    events = []
    spool.on_result = events.append
    for n in range(100):
        (spool.queue / f'junk-{n}').write_text('junk')
    assert rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert len(list(spool.queue.iterdir())) == 36
    assert len(events) == 1 and '64 malformed' in events[0]['reason']
    assert len(list(spool.results.iterdir())) <= 2


def test_results_keep_fifty_per_plugin_and_progress_is_removed(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    for n in range(70):
        rid = f'{n:016x}'
        spool.progress(rid, 'built')
        spool.finish(rid, {'plugin': 'dashboard', 'status': 'deployed'})
    assert len(list(spool.results.glob('*.result.json'))) == 50
    assert not list(spool.results.glob('*.progress.json'))
    assert spool.last_result('dashboard')['id'] == f'{69:016x}'


def test_all_result_entries_have_total_bound(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    from boxmunge import plugin_spool_retention as retention
    monkeypatch.setattr(retention, 'MAX_ENTRIES', 20)
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    for n in range(40):
        spool.finish(f'{n:016x}', {'plugin': f'plugin{n}', 'status': 'refused'})
        spool.progress(f'{n+100:016x}', 'building', plugin=f'plugin{n}')
    assert len(list(spool.results.iterdir())) <= 20


def test_scan_notice_in_result_and_status(runner, monkeypatch, capsys):
    from boxmunge.commands import plugin_deploy_cmd as cmd
    run, _ = runner
    spool = attach(run)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'deployed' and NOTICE not in result['reason']
    monkeypatch.setattr(cmd, 'Spool', lambda _: spool)
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: run.store.read())
    cmd.cmd_plugin_status(['dashboard'])
    assert NOTICE in capsys.readouterr().out


def test_scan_flag_cannot_enable_a_stub(monkeypatch):
    from boxmunge import plugin_redeploy as rd
    assert rd.SCAN_IMPLEMENTED is True and callable(rd.scan_image)
    monkeypatch.setattr(rd, 'scan_image', None)
    with pytest.raises(ValueError, match='scanner.*wired'):
        rd.scan_gate(None, 'dashboard', NEW)


def test_scan_health_warns_only_for_source_plugins(runner, monkeypatch):
    from boxmunge.health_checks.plugin_scan import check_plugin_scan
    from boxmunge.commands.health_cmd import _checks
    run, _ = runner
    monkeypatch.setattr('boxmunge.health_checks.plugin_scan.installed', lambda _: run.store.read())
    check = check_plugin_scan(run.paths)
    assert check.status == 'warn' and 'no fleet scan recorded' in check.detail
    assert 'boxmunge security scan' in check.detail and 'dashboard' in check.detail
    assert 'plugin-scan' in dict(_checks(run.paths))
    run.store.write({})
    assert check_plugin_scan(run.paths).status == 'ok'


def test_scan_upgrade_note():
    root = Path(__file__).resolve().parents[1]
    note = json.loads((root / 'upgrade-notes/0.13.1/0.13.1-source-plugin-scanning.json').read_text())
    assert (note['scope'], note['when'], note['kind']) == ('box', 'after', 'fact')
    assert 'rescan before starting' in note['change'] and '0.13.x' in note['change']


def test_service_hardening():
    root = Path(__file__).resolve().parents[1]
    unit = (root / 'systemd/boxmunge-plugin-runner.service').read_text()
    for option in ('NoNewPrivileges', 'PrivateTmp', 'ProtectKernelTunables', 'ProtectControlGroups', 'RestrictSUIDSGID', 'LockPersonality'):
        assert f'{option}=yes' in unit
    # Git-over-SSH fetches run as deploy with its own ~/.ssh key and known_hosts.
    assert 'ProtectHome=read-only' in unit


@pytest.mark.parametrize('prefix,location', [('boxmunge-plugin-fetch-', 'fetch'), ('plugin-source-', 'root')])
def test_startup_sweep_only_old_owned_exact_directories(paths, tmp_path, prefix, location):
    from boxmunge.plugin_scratch import sweep_stale
    fetch = tmp_path / 'fetch'
    fetch.mkdir()
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    parent = fetch if location == 'fetch' else paths.upgrade_root
    old = parent / (prefix + 'abc123_4')
    old.mkdir()
    target = tmp_path / 'outside'
    target.mkdir()
    (target / 'keep').write_text('kept')
    (old / 'link').symlink_to(target, target_is_directory=True)
    recent = parent / (prefix + 'new12345')
    recent.mkdir()
    foreign = parent / (prefix + 'bad-name')
    foreign.mkdir()
    link = parent / (prefix + 'link1234')
    link.symlink_to(target, target_is_directory=True)
    cutoff = time.time() - 4000
    os.utime(old, (cutoff, cutoff))
    os.utime(foreign, (cutoff, cutoff))
    sweep_stale(paths, fetch_root=fetch, owner=os.getuid())
    assert not old.exists()
    assert recent.exists() and foreign.exists() and link.is_symlink()
    assert (target / 'keep').read_text() == 'kept'


def test_runner_releases_lock_between_requests(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd, plugin_runner_lock as locks
    run, _ = runner
    spool = attach(run)
    for n in range(2):
        spool.submit({**REQUEST, 'id': f'{n:016x}'})
    real_lock, acquisitions = locks.runner_lock, []
    @contextmanager
    def lock(*args, **kwargs):
        with real_lock(*args, **kwargs):
            acquisitions.append(1)
            yield
    monkeypatch.setattr(locks, 'runner_lock', lock)
    seen = []
    real_run = run.run_request
    def execute(*args):
        seen.append(len(acquisitions))
        return real_run(*args)
    monkeypatch.setattr(run, 'run_request', execute)
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert len(seen) == 2 and seen[1] > seen[0]


@pytest.mark.parametrize('step', ['gate', 'ingress', 'socket', 'service', 'down', 'resources', 'retire', 'unregister', 'purge', 'final_ingress', 'marker', 'registry', 'receipt', 'clear', 'sessions', 'phase'])
def test_remove_retry_after_each_step(paths, monkeypatch, step):
    from tests.test_plugin_ownership import backend as backend_factory
    from boxmunge import plugin_backend as pb, plugin_ownership as ownership
    from boxmunge.plugin_lifecycle import PluginManager
    from boxmunge.plugin_store import PluginStore
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    # Use the production teardown with only the host operations replaced.
    backend = backend_factory.__wrapped__(paths, monkeypatch)
    entry = {'revision': 'before', 'grant': {}, 'all': 'observe', 'host': 'ui.example.com',
             'uid': 62000, 'security_view': False, 'phase': 'active', 'release': release(),
             'data_limit_bytes': 1073741824}
    maximum = entry.pop('data_limit_bytes')
    backend.provision('dashboard', entry, {'plugin': {'name': 'dashboard'}})
    entry['data_limit_bytes'] = maximum
    store = PluginStore(paths, owner=os.getuid())
    store.write({'dashboard': entry})
    paths.audit_log.touch()
    manager = PluginManager(paths, backend, store=store)
    state = {'failed': False, 'ingress': 0, 'down': False}
    def fault(current):
        if current == step and not state['failed']:
            state['failed'] = True
            raise OSError('injected ' + step)
    monkeypatch.setattr(manager, '_end_sessions', lambda host: fault('sessions'))
    def ingress(*args):
        state['ingress'] += 1
        fault('ingress' if state['ingress'] == 1 else 'final_ingress')
    monkeypatch.setattr(pb, 'ingress', ingress)
    def systemctl(action, *args):
        fault('socket' if action == 'disable' else 'service')
    monkeypatch.setattr(pb, 'systemctl', systemctl)
    def docker(*args):
        state['down'] = True
        fault('down')
    monkeypatch.setattr(pb, 'docker', docker)
    monkeypatch.setattr('boxmunge.plugin_redeploy.remove_source_resources', lambda *a: fault('resources'))
    backend._refresh_gate = lambda entries: (fault('gate'), 'a'*64)[1]
    def wrap(module, attr, name):
        real = getattr(module, attr)
        def call(*args, **kwargs):
            result = real(*args, **kwargs)
            fault(name)
            return result
        monkeypatch.setattr(module, attr, call)
    wrap(pb, 'durable_rename_dir', 'retire')
    wrap(pb, 'remove_project', 'unregister')
    monkeypatch.setattr(pb.plugin_removal, 'purge_data', lambda *a: fault('purge'))
    wrap(pb.plugin_removal, 'purge_runtime', 'marker')  # --purge deletes the runtime folder, marker included
    wrap(pb.plugin_removal, 'record', 'receipt')
    real_clear = pb.plugin_removal.clear
    def clear(*args):
        fault('clear')
        real_clear(*args)
    monkeypatch.setattr(pb.plugin_removal, 'clear', clear)
    real_write = store.write
    def write(entries):
        if not entries:
            fault('registry')
        real_write(entries)
        if entries:
            fault('phase')
    monkeypatch.setattr(store, 'write', write)
    with pytest.raises(OSError, match='injected'):
        manager.remove('dashboard', purge=True)
    assert state['failed']
    assert store.entries() == {} if step == 'clear' else store.entries()['dashboard']['phase'] == 'removing'
    manager.remove('dashboard', purge=True)
    assert store.entries() == {} and state['down']
    assert not ownership.marker(paths, 'dashboard').exists()


def test_status_discloses_unscanned_installed_image_without_a_result(runner, monkeypatch, capsys):
    from boxmunge.commands import plugin_deploy_cmd as cmd
    run, _ = runner
    spool = attach(run)
    monkeypatch.setattr(cmd, 'Spool', lambda _: spool)
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: run.store.read())
    cmd.cmd_plugin_status(['dashboard'])
    assert NOTICE in capsys.readouterr().out.splitlines()


def test_real_scanner_hook_is_called_and_refusal_propagates(monkeypatch):
    from boxmunge import plugin_redeploy as rd
    monkeypatch.setattr(rd, 'SCAN_IMPLEMENTED', True)
    calls = []
    def scanner(*args):
        calls.append(args)
        raise ValueError('scan refused')
    monkeypatch.setattr(rd, 'scan_image', scanner)
    with pytest.raises(ValueError, match='scan refused'):
        rd.scan_gate('paths', 'dashboard', NEW)
    assert calls == [('paths', 'dashboard', NEW)]


def test_source_build_records_final_image(paths, tmp_path, monkeypatch):
    from boxmunge import plugin_source as source
    from boxmunge.platform_names import plugin_image_tag
    tree = tmp_path / 'tree'
    tree.mkdir()
    (tree / 'Dockerfile').write_text('FROM golang:1 AS build\nFROM python:3\n')
    monkeypatch.setattr(source, 'check_dockerfile', lambda *a: None)
    monkeypatch.setattr(source, '_pinned_contexts', lambda *a: ([], {}))
    monkeypatch.setattr(source, '_build_image', lambda *a: NEW)
    monkeypatch.setattr(source, 'run', lambda *a, **kw: SimpleNamespace(stdout='', returncode=0))
    assert source._build(paths, 'dashboard', tree, {'plugin': {}}) == NEW
    ledger = json.loads((paths.upgrade_root / 'plugin-images.json').read_text())
    assert ledger['dashboard'][NEW] == plugin_image_tag('dashboard', NEW)
    from boxmunge import plugin_runtime_base, root_health
    monkeypatch.setattr(root_health, 'TRUSTED_UID', os.getuid())
    assert plugin_runtime_base.runtime_base(paths, 'dashboard', NEW) == (True, {'python:3'})


def test_progress_has_per_plugin_count_bound(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    for n in range(60):
        spool.progress(f'{n:016x}', 'building', plugin='dashboard')
    assert len(list(spool.results.iterdir())) == 50


def test_retention_reads_cannot_follow_links(paths, tmp_path):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    target = tmp_path / 'keep'
    target.write_text('kept')
    planted = spool.results / ('b'*16 + '.result.json')
    planted.symlink_to(target)
    spool.finish(REQUEST['id'], {'plugin': 'dashboard', 'status': 'deployed'})
    assert target.read_text() == 'kept' and planted.is_symlink()


def test_scratch_sweep_leaves_other_owners(paths, tmp_path):
    from boxmunge.plugin_scratch import sweep_stale
    old = tmp_path / 'boxmunge-plugin-fetch-abc12345'
    old.mkdir()
    os.utime(old, (time.time() - 4000,)*2)
    sweep_stale(paths, fetch_root=tmp_path, owner=os.getuid() + 1)
    assert old.exists()


def test_startup_sweeps_runtime_export_directories(paths):
    from boxmunge.plugin_scratch import sweep_stale
    paths.upgrade_root.mkdir(mode=0o700)
    old = paths.upgrade_root / 'plugin-source-abc12345-image'
    old.mkdir()
    os.utime(old, (time.time() - 4000,)*2)
    sweep_stale(paths, fetch_root=paths.root, owner=os.getuid())
    assert not old.exists()


def test_remove_runner_wait_is_bounded_at_120_seconds(paths, monkeypatch):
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
        with pytest.raises(ValueError, match='busy with dashboard; retry in a few minutes'):
            with runner_lock(paths, timeout=120, plugin='dashboard'):
                pytest.fail('busy runner admitted removal')
        assert 120 <= now[0] < 120.2
    finally:
        os.close(fd)


def test_completed_purge_retry_does_not_require_a_missing_volume(paths, monkeypatch):
    from boxmunge import plugin_removal, plugin_storage
    monkeypatch.setattr(plugin_storage, '_docker', lambda *a: '')
    monkeypatch.setattr(plugin_storage, 'purge', lambda *a: pytest.fail('missing volume was already purged'))
    plugin_removal.purge_data('dashboard', {'release': release()})


def test_startup_bounds_young_results_too(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    from boxmunge import plugin_spool_retention as retention
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    monkeypatch.setattr(retention, 'MAX_ENTRIES', 5)
    for n in range(20):
        (spool.results / (f'{n:016x}.result.json')).write_text(json.dumps({'plugin': 'dashboard'}))
    spool.expire()
    assert len(list(spool.results.iterdir())) <= 5


def test_remove_command_takes_runner_before_upgrade(paths, monkeypatch):
    from boxmunge.commands import plugin_cmd as cmd
    from boxmunge import plugin_runner_lock as locks
    actual_os = SimpleNamespace(**{**vars(os), 'geteuid': lambda: 0})
    monkeypatch.setattr(cmd, 'os', actual_os)
    held = []
    @contextmanager
    def runner_lock(*args, **kw):
        assert kw == {'timeout': 120, 'plugin': 'dashboard'}
        held.append('runner')
        try:
            yield
        finally:
            held.pop()
    @contextmanager
    def upgrade(*args):
        assert held == ['runner']
        yield
    monkeypatch.setattr(locks, 'runner_lock', runner_lock)
    monkeypatch.setattr(cmd, 'root_lock', upgrade)
    monkeypatch.setattr(cmd, '_existing_backend', lambda _: None)
    def remove(*a, **kw):
        assert held == ['runner']
        return False
    monkeypatch.setattr(cmd, 'PluginManager', lambda *a: SimpleNamespace(remove=remove))
    cmd.run(['remove', 'dashboard'], paths)


def test_purge_retry_after_volume_deleted(monkeypatch):
    from boxmunge import plugin_removal as removal, plugin_storage as storage
    volume = [storage.name('dashboard')]
    monkeypatch.setattr(storage, '_docker', lambda *a: '\n'.join(volume))
    def purge(*args, **kwargs):
        volume.clear()
        raise OSError('interrupted after deleting volume')
    monkeypatch.setattr(storage, 'purge', purge)
    with pytest.raises(OSError):
        removal.purge_data('dashboard', {'release': release()})
    removal.purge_data('dashboard', {'release': release()})


@pytest.mark.parametrize('metadata', [None, {'kind': 'registry', 'image': 'example/image'}])
def test_scan_health_and_status_accept_non_source_records(paths, monkeypatch, capsys, metadata):
    from boxmunge.health_checks import plugin_scan
    from boxmunge.commands import plugin_deploy_cmd as cmd
    records = {'dashboard': SimpleNamespace(release=metadata)}
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: records)
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: records)
    monkeypatch.setattr(cmd, 'Spool', lambda _: SimpleNamespace(last_result=lambda _: None))
    assert plugin_scan.check_plugin_scan(paths).status == 'ok'
    cmd.cmd_plugin_status(['dashboard'])
    assert NOTICE not in capsys.readouterr().out


def test_rejected_directory_is_capped(paths, monkeypatch):
    from boxmunge.plugin_spool import Spool
    from boxmunge import plugin_spool_retention as retention
    monkeypatch.setattr(retention, 'MAX_REJECTED', 3)
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    names = [f'{n:016x}.json' for n in range(8)]
    for n, name in enumerate(names):
        (spool.queue / name).mkdir()
        (spool.queue / name / 'f').write_text('x')
        os.utime(spool.queue / name, ns=(n, n))
        with spool.directory(spool.queue, 0o1730) as queue:
            spool._quarantine(queue, name)
    kept = list(spool.rejected.iterdir())
    assert len(kept) == 3
    assert all(p.name.startswith(tuple(names[-3:])) for p in kept)
