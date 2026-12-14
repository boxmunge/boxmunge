# SPDX-License-Identifier: Apache-2.0
"""Deploy commands and installed runner units."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_plugin_redeploy import REQUEST, OLD, NEW, NONCE, runner as runner_fixture

from tests.test_plugin_lifecycle import manager as manager_fixture

runner = runner_fixture
manager = manager_fixture


@pytest.mark.parametrize('status,exit_code', [('deployed', 0), ('refused', 1), ('rolled_back', 1), ('failed', 1)])
def test_command_waits_and_reports(paths, monkeypatch, capsys, status, exit_code):
    from boxmunge.commands import plugin_deploy_cmd as cmd
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    monkeypatch.setattr(cmd, 'BoxPaths', lambda: paths)
    monkeypatch.setattr(cmd, 'Spool', lambda p: spool)
    def sleep(seconds):
        for rid, request, uid in spool.claims():
            spool.finish(rid, {'plugin': request['plugin'], 'status': status, 'reason': 'the result'})
    monkeypatch.setattr(cmd.time, 'sleep', sleep)
    with pytest.raises(SystemExit) as exc:
        cmd.cmd_plugin_deploy(['dashboard', '--bundle', 'other.tar.gz'])
    assert exc.value.code == exit_code
    assert status in capsys.readouterr().out
    cmd.cmd_plugin_status(['dashboard'])
    assert status in capsys.readouterr().out


def test_command_timeout_has_runner_advice(paths, monkeypatch, capsys):
    from boxmunge.commands import plugin_deploy_cmd as cmd
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    monkeypatch.setattr(cmd, 'BoxPaths', lambda: paths)
    monkeypatch.setattr(cmd, 'Spool', lambda p: spool)
    now = [0]
    monkeypatch.setattr(cmd.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(cmd.time, 'sleep', lambda seconds: now.__setitem__(0, now[0] + 31))
    with pytest.raises(SystemExit) as exc:
        cmd.cmd_plugin_deploy(['dashboard'])
    assert exc.value.code == 1 and now[0] >= 900
    assert 'systemctl status boxmunge-plugin-runner.path' in capsys.readouterr().out


def test_command_registration_and_help():
    from boxmunge.cli import COMMANDS
    from boxmunge.shell import ALLOWED_COMMANDS
    from boxmunge.commands.usage import usage_for
    for command in ('plugin-deploy', 'plugin-rollback', 'plugin-status'):
        assert command in COMMANDS and command in ALLOWED_COMMANDS
        assert command in usage_for(command)
    assert '_plugin-runner' in COMMANDS and '_plugin-runner' not in ALLOWED_COMMANDS


def test_units_exist_and_root_single_instance():
    root = Path(__file__).resolve().parents[1]
    unit = (root / 'systemd/boxmunge-plugin-runner.service').read_text()
    assert 'Type=exec' in unit
    # Explicit User=/Group= with NoNewPrivileges and the seccomp-backed options
    # drops CAP_SETUID, so the deploy-side fetch fails (0.13.1 gate F-R1).
    assert '\nUser=' not in unit and '\nGroup=' not in unit
    assert 'NoNewPrivileges=yes' in unit and 'ProtectHome=read-only' in unit
    assert 'ReadWritePaths=-/root/.docker -/root/.cache/trivy' in unit
    assert 'Environment=TRIVY_CACHE_DIR=/root/.cache/trivy' in unit
    installer = (root / 'bootstrap/systemd-units.sh').read_text()
    assert 'for dir in "${ROOT_HOME}/.docker" "${ROOT_HOME}/.cache" "${ROOT_HOME}/.cache/trivy"; do' in installer
    assert 'ROOT_HOME="${BOXMUNGE_ROOT_HOME:-/root}"' in installer
    assert '[Install]' not in unit and 'TimeoutStopSec=' in unit
    assert 'ExecStart=/opt/boxmunge/bin/boxmunge-server _plugin-runner' in unit
    path = (root / 'systemd/boxmunge-plugin-runner.path').read_text()
    assert 'DirectoryNotEmpty=/opt/boxmunge/spool/plugin-requests/queue' in path
    assert 'boxmunge-plugin-runner.path' in (root / 'bootstrap/systemd-units.sh').read_text()


def test_runner_refuses_removed_and_reinstalled_registration(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_source import SourceArtifact
    from tests.test_plugin_source import MANIFEST
    run, backend = runner
    def build(p, n, spec, before_build, **kw):
        before_build(SourceArtifact(MANIFEST, '', 'bundle.tar.gz', '', 'e'*64, '2.0.0'))
        entries = run.store.entries()
        entries['dashboard']['revision'] = 'reinstalled'
        entries['dashboard']['release']['nonce'] = 'f'*32
        run.store.write(entries)
        return SourceArtifact(MANIFEST, NEW, 'bundle.tar.gz', '', 'b'*64, '2.0.0')
    monkeypatch.setattr(rd, 'build_source', build)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'changed during' in result['reason']
    assert backend.running == OLD and run.store.entries()['dashboard']['release']['nonce'] != NONCE


def test_prunes_only_images_before_previous(paths, monkeypatch):
    from boxmunge import plugin_images as images
    from tests.test_plugin_redeploy import release
    old = 'sha256:' + 'f'*64
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        if argv[1:3] == ['image', 'ls']:
            return SimpleNamespace(stdout='\n'.join(f'{image} boxmunge-plugin/dashboard:{image[7:19]}' for image in (OLD, NEW, old)), returncode=0)
        return SimpleNamespace(stdout='', returncode=0)
    monkeypatch.setattr(images, 'run', docker)
    for image in (OLD, NEW, old):
        images.record_image(paths, 'dashboard', image)
    current = release(NEW)
    current['previous'] = release(OLD)
    images.prune_images(paths, 'dashboard', current)
    removes = [a for a in calls if 'rm' in a]
    assert len(removes) == 2
    assert any(a[-1] == old for a in removes)
    assert not any(a[-1] in (NEW, OLD) for a in removes)


def test_remove_cleans_images_cache_and_pending_requests(paths, monkeypatch):
    from boxmunge import plugin_redeploy as rd, plugin_images, project_builder
    from boxmunge.plugin_spool import Spool
    from tests.test_plugin_redeploy import release
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    spool.submit(REQUEST)
    calls = []
    monkeypatch.setattr(rd, 'Spool', lambda p, **kw: spool)
    monkeypatch.setattr(plugin_images, 'prune_images', lambda *a, **kw: calls.append('images'))
    monkeypatch.setattr(project_builder, 'remove', lambda name: calls.append('cache'))
    rd.remove_source_resources(paths, 'dashboard', release())
    assert calls == ['images', 'cache']
    assert not list(spool.queue.iterdir())
    assert spool.result(REQUEST['id'])['status'] == 'refused'


def test_audit_log_carries_all_stages(runner):
    run, backend = runner
    run.run_request(REQUEST, os.getuid())
    rows = [json.loads(row) for row in run.paths.audit_log.read_text().splitlines()]
    assert [r['params']['stage'] for r in rows] == ['accepted', 'built', 'swapped']
    for row in rows:
        assert row['params']['plugin'] == 'dashboard'
        assert row['params']['request_id'] == REQUEST['id']
        assert row['params']['requester_uid'] == os.getuid()
    assert rows[-1]['params']['commit_or_sha256'] == 'e'*64


def test_health_wait_checks_running_image_and_bounded_health(monkeypatch):
    from boxmunge.plugin_backend import DockerPluginBackend
    from boxmunge import docker_containers
    backend = object.__new__(DockerPluginBackend)
    container = SimpleNamespace(name='ui', service='ui', oneoff=False, running=True, image_id=NEW, health='healthy')
    monkeypatch.setattr(docker_containers, 'project_containers', lambda name: [container])
    backend.wait_healthy('dashboard', NEW)
    container.running = False
    with pytest.raises(ValueError, match='failed to start'):
        backend.wait_healthy('dashboard', NEW)
    container.running, container.health = True, 'unhealthy'
    with pytest.raises(ValueError, match='unhealthy'):
        backend.wait_healthy('dashboard', NEW)
    container.health = 'starting'
    with pytest.raises(ValueError, match='within'):
        backend.wait_healthy('dashboard', NEW, timeout=0)
    container.health = None
    from boxmunge import plugin_backend as pb
    now = [0]
    monkeypatch.setattr(pb.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(pb.time, 'sleep', lambda s: now.__setitem__(0, now[0]+s))
    monkeypatch.setattr(pb, 'container_start_stamp', lambda n: ('ui', 'start', 0))
    backend.wait_healthy('dashboard', NEW)
    with pytest.raises(ValueError):
        backend.wait_healthy('dashboard', OLD)


@pytest.mark.parametrize('point', ['after_intent', 'after_registration', 'after_compose', 'before_commit'])
def test_drain_reconciles_before_consuming_another_request(runner, monkeypatch, point):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_spool import Spool
    run, backend = runner
    spool = Spool(run.paths, owner=os.getuid())
    spool.initialize()
    run.spool = spool
    spool.submit(REQUEST)
    class Crash(BaseException):
        pass
    run.fault = lambda step: (_ for _ in ()).throw(Crash()) if step == point else None
    with pytest.raises(Crash):
        rd.drain_queue(run.paths, run, spool, {os.getuid()})
    run.fault = lambda step: None
    # A second request sees the reconciled state; it does not repeat the first build.
    spool.submit({**REQUEST, 'id': 'f'*16, 'action': 'rollback'})
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert spool.result(REQUEST['id'])['status'] in ('deployed', 'rolled_back')
    assert spool.result('f'*16)['status'] in ('deployed', 'refused')
    assert not list(spool.queue.iterdir())


def test_audit_failure_writes_failed_result_without_building(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    monkeypatch.setattr(run, 'event', lambda *a, **kw: (_ for _ in ()).throw(OSError('audit log unavailable')))
    monkeypatch.setattr(rd, 'build_source', lambda *a, **kw: pytest.fail('must fail before build'))
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'failed' and 'audit log' in result['reason']
    assert backend.running == OLD


def test_commit_removes_intent_before_pruning_and_recovers_cleanup_crash(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    run, backend = runner
    class Crash(BaseException):
        pass
    def prune(*args):
        assert not run.intent_path.exists()
        raise Crash()
    monkeypatch.setattr(rd, 'prune_images', prune)
    with pytest.raises(Crash):
        run.run_request(REQUEST, os.getuid())
    assert not run.intent_path.exists() and run.cleanup_path.exists()
    monkeypatch.setattr(rd, 'prune_images', lambda *a: None)
    result = run.reconcile()
    assert result['status'] == 'deployed' and backend.running == NEW
    assert not run.cleanup_path.exists() and run.reconcile() is None


@pytest.mark.skipif(os.geteuid() != 0 or not hasattr(os, 'O_PATH'), reason='requires Linux root to switch to a second uid')
def test_spool_permissions_enforced_for_deploy_uid(paths):
    from boxmunge.plugin_spool import Spool
    spool = Spool(paths, group=65534)
    spool.initialize()
    spool.submit(REQUEST)
    queue = os.open(spool.queue, os.O_PATH | os.O_DIRECTORY)
    results = os.open(spool.results, os.O_PATH | os.O_DIRECTORY)
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            for operation in (
                lambda: os.open(REQUEST['id'] + '.json', os.O_RDONLY, dir_fd=queue),
                lambda: os.unlink(REQUEST['id'] + '.json', dir_fd=queue),
                lambda: os.open('forged.json', os.O_CREAT | os.O_WRONLY, 0o600, dir_fd=results),
                lambda: os.open('.', os.O_RDONLY | os.O_DIRECTORY, dir_fd=queue),
            ):
                try:
                    operation()
                except PermissionError:
                    continue
                os._exit(2)
            # The queue allows creation while denying reads and deletion of another owner's file.
            fd = os.open('my-request.json', os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600, dir_fd=queue)
            os.close(fd)
            os._exit(0)
        except BaseException:
            os._exit(3)
    try:
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
    finally:
        os.close(queue)
        os.close(results)


def test_remove_keeps_unrecorded_root_pins_without_discovery(paths, monkeypatch):
    from boxmunge import plugin_images as images
    from tests.test_plugin_redeploy import release
    calls = []
    def docker(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(stdout='', stderr='', returncode=0)
    monkeypatch.setattr(images, 'run', docker)
    record = release(NEW)
    record['previous'] = release(OLD)
    images.prune_images(paths, 'dashboard', record, remove=True)
    assert not any(a[-1] in (NEW, OLD) and 'rm' in a for a in calls)
    assert any(a[1:3] == ['buildx', 'rm'] for a in calls)


def test_image_resources_cleaned_when_intent_write_fails(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_source import SourceArtifact
    from tests.test_plugin_source import MANIFEST
    run, backend = runner
    cleaned = []
    resources = SimpleNamespace(cleanup=lambda: cleaned.append(True))
    def build(p, name, spec, before_build, **kw):
        artifact = SourceArtifact(MANIFEST, NEW, 'bundle.tar.gz', '', 'e'*64, '2.0.0', resources)
        before_build(artifact)
        return artifact
    monkeypatch.setattr(rd, 'build_source', build)
    monkeypatch.setattr(run, '_journal', lambda doc: (_ for _ in ()).throw(OSError('cannot write intent')))
    assert run.run_request(REQUEST, os.getuid())['status'] == 'failed'
    assert cleaned == [True] and backend.running == OLD


def test_drain_preserves_claim_when_interrupted_before_journal(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_spool import Spool
    run, backend = runner
    spool = Spool(run.paths, owner=os.getuid())
    spool.initialize()
    run.spool = spool
    spool.submit(REQUEST)
    class Crash(BaseException):
        pass
    monkeypatch.setattr(rd, 'build_source', lambda *a, **kw: (_ for _ in ()).throw(Crash()))
    with pytest.raises(Crash):
        rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert list(spool.processing.iterdir())
    rd.drain_queue(run.paths, run, spool, {os.getuid()})
    assert spool.result(REQUEST['id'])['status'] == 'failed'
    assert not list(spool.processing.iterdir()) and backend.running == OLD


def test_old_source_refusal_names_exact_root_source_command(runner):
    run, backend = runner
    entries = run.store.entries()
    del entries['dashboard']['release']['nonce']
    run.store.write(entries)
    result = run.run_request(REQUEST, os.getuid())
    assert 'sudo boxmunge-server plugin install --source bundle.tar.gz --host ui.example.com' in result['reason']


def test_source_remove_calls_resource_cleanup_before_dropping_registration(manager, monkeypatch):
    from boxmunge import plugin_source, plugin_redeploy
    from tests.test_plugin_source import MANIFEST
    def build(p, name, spec, before_build):
        artifact = plugin_source.SourceArtifact(MANIFEST, OLD, 'bundle.tar.gz', '', 'b'*64, '1.2.3')
        before_build(artifact)
        return artifact
    called = []
    monkeypatch.setattr(plugin_source, 'build_source', build)
    def cleanup(paths, name, release):
        assert manager.store.entries()[name]['phase'] == 'removing'
        assert 'remove' in manager.backend.calls
        called.append(name)
    monkeypatch.setattr(plugin_redeploy, 'remove_source_resources', cleanup)
    manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    manager.remove('dashboard')
    assert called == ['dashboard'] and not manager.store.entries()


def test_drain_reports_invalid_and_uninstalled_requests_without_a_backend(paths):
    from boxmunge.plugin_redeploy import Runner, drain_queue
    from boxmunge.plugin_spool import Spool
    from boxmunge.plugin_store import PluginStore
    spool = Spool(paths, owner=os.getuid())
    spool.initialize()
    paths.audit_log.touch()
    spool.submit(REQUEST)
    (spool.queue / ('b'*16 + '.json')).write_bytes(b'x'*4097)
    run = Runner(paths, None, store=PluginStore(paths, owner=os.getuid()), spool=spool)
    drain_queue(paths, run, spool, {os.getuid()})
    assert spool.result(REQUEST['id'])['status'] == 'refused'
    assert spool.result('b'*16)['status'] == 'refused'
    assert not list(spool.queue.iterdir())


def test_named_bundle_with_another_plugin_manifest_is_refused(runner, monkeypatch):
    import copy
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_source import SourceArtifact
    from tests.test_plugin_source import MANIFEST
    run, backend = runner
    manifest = copy.deepcopy(MANIFEST)
    manifest['project'] = manifest['plugin']['name'] = 'another'
    def build(p, name, spec, before_build, **kw):
        assert name == 'dashboard' and spec == {'bundle': 'another.tar.gz'}
        before_build(SourceArtifact(manifest, '', 'another.tar.gz', '', 'b'*64, '2.0.0'))
        pytest.fail('another plugin manifest must be refused before build')
    monkeypatch.setattr(rd, 'build_source', build)
    result = run.run_request({**REQUEST, 'bundle': 'another.tar.gz'}, os.getuid())
    assert result['status'] == 'refused' and 'name' in result['reason']
    assert backend.running == OLD


def test_remove_during_build_leaves_registration_and_backend_ready_to_retry(manager, monkeypatch):
    import fcntl
    from boxmunge import plugin_source
    from boxmunge.lock_file import open_root_lock
    from tests.test_plugin_source import MANIFEST
    def build(p, name, spec, before_build):
        artifact = plugin_source.SourceArtifact(MANIFEST, OLD, 'bundle.tar.gz', '', 'b'*64, '1.2.3')
        before_build(artifact)
        return artifact
    monkeypatch.setattr(plugin_source, 'build_source', build)
    manager.install({'bundle': 'bundle.tar.gz'}, confirm_operate=True)
    fd = open_root_lock(manager.paths, manager.paths.upgrade_root / 'plugin-build.lock')
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(ValueError, match='another plugin build'):
            manager.remove('dashboard')
        assert 'remove' not in manager.backend.calls
        assert manager.store.entries()['dashboard']['phase'] == 'active'
    finally:
        os.close(fd)


def test_remove_keeps_ownership_until_source_cleanup_succeeds(paths, monkeypatch):
    from boxmunge import plugin_backend as backend
    from tests.test_plugin_redeploy import release
    runtime = paths.config / 'plugin-runtime/dashboard'
    runtime.mkdir(parents=True)
    (runtime / 'compose.yml').write_text('services: {}')
    marker = paths.config / 'test-owner'
    marker.touch()
    calls = []
    monkeypatch.setattr(backend.ownership, 'runtime', lambda *a: runtime)
    monkeypatch.setattr(backend.ownership, 'record', lambda *a: None)
    monkeypatch.setattr(backend.ownership, 'marker', lambda *a: marker)
    monkeypatch.setattr(backend, 'systemctl', lambda *a: None)
    monkeypatch.setattr(backend, 'ingress', lambda *a: None)
    monkeypatch.setattr(backend, 'docker', lambda *args: calls.append(args))
    obj = object.__new__(backend.DockerPluginBackend)
    obj.paths, obj.offset, obj.auth_host = paths, 65536, 'auth.example.com'
    obj._refresh_gate = lambda entries: 'token'
    entry = {'uid': 62000, 'revision': 'before', 'phase': 'removing', 'release': release()}
    def fail():
        assert any(args[-1] == 'down' for args in calls)
        raise OSError('cannot remove source image')
    with pytest.raises(OSError, match='cannot remove source image'):
        obj.remove('dashboard', entry, {'dashboard': entry}, before_retire=fail)
    assert marker.exists()


def test_root_source_hint_selects_requested_git_ref():
    from boxmunge.redeploy_hint import plugin_install_command
    from tests.test_plugin_redeploy import release
    record = release()
    record.update(source='ssh://git@example.com/repo', ref='main', path='plugins/ui', commit_or_sha256='b'*40)
    hint = plugin_install_command({'release': record, 'host': 'ui.example.com'}, 'dashboard', {'ref': 'feature'})
    assert '--source ssh://git@example.com/repo --path plugins/ui --ref feature --host ui.example.com' in hint


def test_manifest_refusal_records_resolved_content_label(runner, monkeypatch):
    import copy
    from boxmunge import plugin_redeploy as rd
    from boxmunge.plugin_source import SourceArtifact
    from tests.test_plugin_source import MANIFEST
    run, backend = runner
    manifest = copy.deepcopy(MANIFEST)
    manifest['plugin']['role'] = 'service'
    def build(p, name, spec, before_build, **kw):
        before_build(SourceArtifact(manifest, '', 'bundle.tar.gz', '', 'f'*64, '2.0.0'))
        pytest.fail('must refuse before building')
    monkeypatch.setattr(rd, 'build_source', build)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused'
    assert result['commit_or_sha256'] == 'f'*64
    row = json.loads(run.paths.audit_log.read_text().splitlines()[-1])
    assert row['params']['commit_or_sha256'] == 'f'*64
