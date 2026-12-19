# SPDX-License-Identifier: Apache-2.0
"""plugin-update: the deploy user names a registry plugin and a version; root
re-derives every trust input from the registration and swaps through the
same runner, scan gate and rollback as source redeploys."""
import copy
import json
import os
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from boxmunge.plugin_publisher import TAG_SUFFIXES
from tests.test_plugin_publisher import pin
from tests.test_plugin_source import MANIFEST
from tests.test_plugin_lifecycle import manager as manager_fixture

manager = manager_fixture

REPO = 'ghcr.io/owner/dashboard'
D1, D2, D3 = ('sha256:' + c * 64 for c in '123')
LOCAL = {f'{REPO}@{D1}': 'sha256:' + 'a' * 64, f'{REPO}@{D2}': 'sha256:' + 'b' * 64,
         f'{REPO}@{D3}': 'sha256:' + 'c' * 64}
DIGESTS = {'1.0.0': D1, '1.1.0': D2, '1.2.0': D3, '1.1.0-rc.1': D3}
NO_RC = pin(TAG_SUFFIXES[3])
WITH_RC = pin(TAG_SUFFIXES[2])
REQUEST = {'v': 1, 'id': 'a' * 16, 'plugin': 'dashboard', 'action': 'update', 'version': '1.1.0'}


def registry_release(publisher=NO_RC, digest=D1, version='1.0.0'):
    return {'image': f'{REPO}@{digest}', 'version': version, 'publisher': asdict(publisher), 'role': 'ui'}


@pytest.fixture
def runner(paths, monkeypatch):
    from boxmunge import plugin_policy
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    from boxmunge import plugin_redeploy as rd, plugin_registry_update as reg, plugin_images
    from boxmunge.plugin_store import PluginStore
    store = PluginStore(paths, owner=os.getuid())
    entry = {'revision': 'revision-before', 'grant': {}, 'all': 'observe', 'host': 'ui.example.com',
             'uid': 62000, 'security_view': False, 'phase': 'active', 'release': registry_release()}
    store.write({'dashboard': entry})
    paths.audit_log.touch()
    backend = SimpleNamespace(running=LOCAL[f'{REPO}@{D1}'], fail=set(), verified=[], manifest=MANIFEST,
                              removed=[], scanned=[], refuse_scan=set())

    def artifact(repo, version, signer):
        backend.verified.append((repo, version, signer))
        return {'image': f'{repo}@{DIGESTS[version]}', 'manifest': copy.deepcopy(backend.manifest)}
    backend.artifact = artifact
    backend.image_present = lambda image: True
    backend.current_image = lambda name: backend.running

    def start(name, entry, entries):
        backend.running = LOCAL[entry['release']['image']]
        if entry['release']['image'] in backend.fail:
            raise ValueError('unhealthy new image')
    backend.redeploy = start
    backend.withdraw = lambda name, entry, entries: setattr(backend, 'running', None)
    backend.wait_healthy = lambda name, image: None

    def scan(paths, name, image):
        backend.scanned.append(image)
        if image in backend.refuse_scan:
            raise ValueError(f'Plugin {name}: image {image} is still quarantinable (CVE-1); ship a fixed release')
    monkeypatch.setattr(rd, 'scan_image', scan)
    monkeypatch.setattr(reg, 'local_image', lambda ref: LOCAL[ref])
    monkeypatch.setattr(plugin_images, '_remove', lambda kind, name: backend.removed.append(name))
    monkeypatch.setattr(rd, 'require_stable_platform', lambda p: None)
    return rd.Runner(paths, backend, store=store), backend


def release_of(run):
    return run.store.entries()['dashboard']['release']


def test_version_accepted_verifies_recorded_pin_at_exact_tag(runner):
    run, backend = runner
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'deployed', result['reason']
    (repo, version, signer), = backend.verified
    assert (repo, version) == (REPO, '1.1.0')
    assert signer.subject_regexp.endswith(r'@refs/tags/1\.1\.0$')
    assert (signer.issuer, signer.source_repository) == (NO_RC.issuer, NO_RC.source_repository)
    release = release_of(run)
    assert release['image'] == f'{REPO}@{D2}' and release['version'] == '1.1.0'
    assert release['publisher'] == asdict(NO_RC) and release['role'] == 'ui'
    assert release['previous']['image'] == f'{REPO}@{D1}'
    assert run.store.entries()['dashboard']['host'] == 'ui.example.com'
    assert backend.running == LOCAL[f'{REPO}@{D2}']
    assert LOCAL[f'{REPO}@{D2}'] in backend.scanned
    assert result['commit_or_sha256'] == D2


def test_rc_refused_by_pin_without_rc_group(runner):
    run, backend = runner
    result = run.run_request({**REQUEST, 'version': '1.1.0-rc.1'}, os.getuid())
    assert result['status'] == 'refused'
    assert 'not a release tag its publisher pin accepts' in result['reason']
    assert 'sudo boxmunge-server plugin remove dashboard' in result['reason']
    assert not backend.verified and release_of(run)['image'] == f'{REPO}@{D1}'


def test_rc_accepted_by_pin_with_rc_group(runner):
    run, backend = runner
    entries = run.store.entries()
    entries['dashboard']['release'] = registry_release(WITH_RC)
    run.store.write(entries)
    result = run.run_request({**REQUEST, 'version': '1.1.0-rc.1'}, os.getuid())
    assert result['status'] == 'deployed', result['reason']
    assert backend.verified[0][2].subject_regexp.endswith(r'@refs/tags/1\.1\.0\-rc\.1$')


@pytest.mark.parametrize('extra', [
    {'publisher': {'issuer': 'https://evil.example'}}, {'image': 'ghcr.io/evil/x'},
    {'issuer': 'https://evil.example'}, {'subject': '^.*$'}, {'repository': 'evil/x'},
    {'host': 'other.example.com'}, {'role': 'service'}])
def test_request_supplying_trust_inputs_is_refused(runner, extra):
    from boxmunge.plugin_redeploy import parse_request
    run, backend = runner
    with pytest.raises(ValueError, match='come from the installed registration'):
        parse_request(json.dumps({**REQUEST, **extra}).encode())
    result = run.run_request({**REQUEST, **extra}, os.getuid())
    assert result['status'] == 'refused' and 'sudo boxmunge-server plugin install' in result['reason']
    assert not backend.verified


@pytest.mark.parametrize('change', [
    {'action': 'update'}, {'version': 'latest'}, {'version': '1.2'}, {'version': '../1.2.3'},
    {'version': 'sha256:' + 'a' * 64}, {'version': 1}, {'action': 'deploy'},
    {'action': 'rollback'}, {'ref': 'main'}])
def test_request_version_grammar(change):
    from boxmunge.plugin_redeploy import parse_request
    doc = {**REQUEST, **change}
    if change == {'action': 'update'}:
        del doc['version']
    with pytest.raises(ValueError):
        parse_request(json.dumps(doc).encode())


@pytest.mark.parametrize('field,value,why', [
    ('role', 'service', 'changes the plugin role from ui to service'),
    ('name', 'another', 'names plugin another, not dashboard')])
def test_role_or_name_change_is_refused(runner, field, value, why):
    run, backend = runner
    manifest = copy.deepcopy(MANIFEST)
    manifest['plugin'][field] = value
    if field == 'name':
        manifest['project'] = value
    backend.manifest = manifest
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and why in result['reason']
    if field == 'role':
        assert 'trust change' in result['reason']
        assert (f'sudo boxmunge-server plugin install {REPO} --version 1.1.0 --publisher-issuer'
                in result['reason'] and '--host ui.example.com' in result['reason'])
    assert release_of(run)['image'] == f'{REPO}@{D1}' and backend.running == LOCAL[f'{REPO}@{D1}']
    assert backend.removed == [f'{REPO}@{D2}']  # the refused pull is not kept


def test_host_stays_from_registration(runner):
    run, backend = runner
    manifest = copy.deepcopy(MANIFEST)
    manifest['plugin']['routes']['host'] = 'elsewhere'
    backend.manifest = manifest
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'deployed'
    assert run.store.entries()['dashboard']['host'] == 'ui.example.com'


def test_scan_refusal_keeps_running_release(runner):
    run, backend = runner
    backend.refuse_scan.add(LOCAL[f'{REPO}@{D2}'])
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'quarantinable' in result['reason']
    assert release_of(run)['image'] == f'{REPO}@{D1}' and backend.running == LOCAL[f'{REPO}@{D1}']
    assert 'Nothing was changed' in result['reason'] and 'retry plugin-update' not in result['reason']
    assert not os.path.lexists(run.ready_path)
    assert backend.removed == [f'{REPO}@{D2}']


def test_scan_inventory_for_registry_candidate_is_the_image_alone(runner, monkeypatch):
    from boxmunge.commands.security_scan_inputs import ProjectScanError, plugin_inventory
    run, _ = runner
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: run.store.read())
    candidate = LOCAL[f'{REPO}@{D2}']
    assert [t.image_ref for t in plugin_inventory(run.paths, 'dashboard', image_id=candidate).targets] == [candidate]
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    monkeypatch.setattr('boxmunge.plugin_registry_update.local_image', lambda ref: LOCAL[ref])
    fleet = plugin_inventory(run.paths, 'dashboard')  # fleet scans: the registered image by ID
    assert [t.image_ref for t in fleet.targets] == [LOCAL[f'{REPO}@{D1}']]
    with pytest.raises(ProjectScanError, match='has no registration'):
        plugin_inventory(run.paths, 'missing')


def test_rollback_restores_previous_registry_image(runner):
    run, backend = runner
    assert run.run_request(REQUEST, os.getuid())['status'] == 'deployed'
    result = run.run_request({'v': 1, 'id': 'b' * 16, 'plugin': 'dashboard', 'action': 'rollback'}, os.getuid())
    assert result['status'] == 'deployed', result['reason']
    release = release_of(run)
    assert release['image'] == f'{REPO}@{D1}' and release['version'] == '1.0.0'
    assert release['previous']['image'] == f'{REPO}@{D2}'
    assert backend.running == LOCAL[f'{REPO}@{D1}']
    assert backend.scanned[-1] == LOCAL[f'{REPO}@{D1}']


def test_failed_start_restores_and_prunes_only_unpinned(runner):
    run, backend = runner
    assert run.run_request(REQUEST, os.getuid())['status'] == 'deployed'
    assert backend.removed == []  # D1 is previous: kept
    assert run.run_request({**REQUEST, 'id': 'c' * 16, 'version': '1.2.0'}, os.getuid())['status'] == 'deployed'
    assert backend.removed == [f'{REPO}@{D1}']  # neither current nor previous any more
    backend.removed.clear()
    entries = run.store.entries()
    backend.fail.add(f'{REPO}@{D1}')
    entries['dashboard']['release']['previous'] = None
    run.store.write(entries)
    DIGESTS['1.3.0'] = D1
    try:
        result = run.run_request({**REQUEST, 'id': 'd' * 16, 'version': '1.3.0'}, os.getuid())
    finally:
        del DIGESTS['1.3.0']
    assert result['status'] == 'rolled_back' and backend.running == LOCAL[f'{REPO}@{D3}']
    assert release_of(run)['image'] == f'{REPO}@{D3}'


def test_no_previous_refuses_rollback_plainly(runner):
    run, _ = runner
    result = run.run_request({'v': 1, 'id': 'b' * 16, 'plugin': 'dashboard', 'action': 'rollback'}, os.getuid())
    assert result['status'] == 'refused'
    assert result['reason'] == 'Plugin dashboard has no previous release to roll back to; nothing was changed.'


def test_kind_mismatch_names_the_right_command(runner):
    run, _ = runner
    result = run.run_request({'v': 1, 'id': 'b' * 16, 'plugin': 'dashboard', 'action': 'deploy'}, os.getuid())
    assert result['status'] == 'refused' and 'plugin-update dashboard --version X.Y.Z' in result['reason']


def test_update_refused_for_source_plugin(runner):
    from tests.test_plugin_redeploy import release
    run, _ = runner
    entries = run.store.entries()
    entries['dashboard']['release'] = release()
    run.store.write(entries)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'plugin-deploy dashboard' in result['reason']


def test_same_version_already_running(runner):
    run, _ = runner
    result = run.run_request({**REQUEST, 'version': '1.0.0'}, os.getuid())
    assert result['status'] == 'refused' and 'already runs release 1.0.0' in result['reason']


def test_signature_failure_is_plain(runner):
    from boxmunge.supply_chain.verify import VerifyError
    run, backend = runner
    def refuse(repo, version, signer):
        raise VerifyError('no matching signatures')
    backend.artifact = refuse
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'not signed by the installed publisher pin' in result['reason']
    assert 'Nothing was changed' in result['reason']


def test_cli_queues_only_name_and_version(monkeypatch):
    from boxmunge.commands import plugin_deploy_cmd as cmd
    submitted = []
    monkeypatch.setattr(cmd, 'Spool', lambda paths: SimpleNamespace(submit=submitted.append))
    monkeypatch.setattr(cmd, 'BoxPaths', lambda: None)
    monkeypatch.setattr(cmd, 'wait_result', lambda spool, rid: 'deployed')
    with pytest.raises(SystemExit) as exit_info:
        cmd.cmd_plugin_update(['dashboard', '--version', '1.1.0'])
    assert exit_info.value.code == 0
    (request,), = [submitted]
    assert set(request) == {'v', 'id', 'plugin', 'action', 'version'}
    assert (request['action'], request['version']) == ('update', '1.1.0')
    with pytest.raises(SystemExit) as exit_info:
        cmd.cmd_plugin_update(['dashboard'])
    assert exit_info.value.code == 2


def test_older_version_refused_same_version_already_runs(runner):
    run, backend = runner
    DIGESTS['0.9.0'] = D2
    try:
        older = run.run_request({**REQUEST, 'version': '0.9.0'}, os.getuid())
    finally:
        del DIGESTS['0.9.0']
    assert older['status'] == 'refused' and '0.9.0 is older' in older['reason']
    assert 'plugin-rollback dashboard' in older['reason'] and 'sudo boxmunge-server plugin install' in older['reason']
    assert not backend.verified
    same = run.run_request({**REQUEST, 'id': 'b' * 16, 'version': '1.0.0'}, os.getuid())
    assert same['status'] == 'refused' and 'already runs release 1.0.0' in same['reason']


@pytest.mark.parametrize('installed,requested,older', [
    ('1.2.0', '1.1.9', True), ('1.2.0', '1.2.0-rc.1', True), ('1.2.0-rc.2', '1.2.0-rc.10', False),
    ('1.2.0-rc.1', '1.2.0', False), ('1.9.0', '1.10.0', False)])
def test_semver_order(installed, requested, older):
    from boxmunge.plugin_registry_update import semver_key
    assert (semver_key(requested) < semver_key(installed)) is older


def test_platform_starter_refused_pointing_to_upgrade(runner):
    from boxmunge.ui_enable import STARTER_REPOSITORY
    run, backend = runner
    entries = run.store.entries()
    release = entries['dashboard']['release']
    release['image'] = f'{STARTER_REPOSITORY}@{D1}'
    release['publisher'] = {**release['publisher'], 'match_prefix': STARTER_REPOSITORY}
    run.store.write(entries)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'boxmunge upgrade' in result['reason']
    assert not backend.verified


def test_inspect_marks_pulled_image_when_it_refuses_after_pull(monkeypatch):
    from boxmunge import plugin_artifact
    monkeypatch.setattr(plugin_artifact, 'probe_digest', lambda ref: D2)
    monkeypatch.setattr(plugin_artifact, 'verify_identity', lambda *a: None)

    def docker(*args, **kw):
        if args[0] == 'image':
            raise ValueError('reserved labels')
        return b''
    monkeypatch.setattr(plugin_artifact, 'docker', docker)
    with pytest.raises(ValueError) as caught:
        plugin_artifact.inspect(REPO, '1.1.0', NO_RC)
    assert caught.value.pulled == f'{REPO}@{D2}'


def test_runner_discards_image_pulled_by_failed_inspect(runner):
    run, backend = runner

    def refuse(repo, version, signer):
        exc = ValueError('Signed plugin manifest archive is invalid.')
        exc.pulled = f'{repo}@{D2}'
        raise exc
    backend.artifact = refuse
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and backend.removed == [f'{REPO}@{D2}']


@pytest.mark.parametrize('incomplete', [False, True])
def test_registry_install_scans_before_any_change(manager, incomplete):
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    from boxmunge.commands.security_scan_plugins import PluginScanIncomplete
    from tests.test_plugin_lifecycle import IMAGE, install
    manager.backend.scan_refusal = (PluginScanIncomplete('Plugin dashboard: incomplete scan: db down') if incomplete
                                    else ProjectScanError('Plugin dashboard: image x is still quarantinable (CVE-1)'))
    with pytest.raises(ValueError) as caught:
        install(manager)
    reason = str(caught.value)
    assert 'Nothing was installed.' in reason
    assert ('did not complete' in reason and 'Retry the same plugin install' in reason) if incomplete else (
        'quarantinable' in reason and 'once the publisher ships a fixed release' in reason)
    assert manager.backend.scanned == [IMAGE] and 'provision' not in manager.backend.calls
    assert not os.path.lexists(manager.store.path) or manager.store.entries() == {}


def test_registry_install_scan_refusal_keeps_installed_release(manager):
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    from tests.test_plugin_lifecycle import install
    first = install(manager)
    manager.backend.scan_refusal = ProjectScanError('Plugin dashboard: still quarantinable (CVE-1)')
    with pytest.raises(ValueError, match='keeps running its installed release'):
        install(manager)
    assert manager.store.entries()['dashboard'] == {k: v for k, v in first.items() if k != 'name'}


def test_backend_scans_by_local_id_and_discards_only_unpinned(monkeypatch):
    from boxmunge import plugin_images, plugin_registry_update as reg
    from boxmunge.commands import quarantine_gate
    from boxmunge.plugin_backend import DockerPluginBackend
    backend = object.__new__(DockerPluginBackend)
    backend.paths = None
    removed, calls = [], []
    monkeypatch.setattr(reg, 'local_image', lambda ref: LOCAL[ref])
    monkeypatch.setattr(plugin_images, '_remove', lambda kind, name: removed.append(name))
    monkeypatch.setattr(quarantine_gate, 'scan_plugin_image',
                        lambda paths, name, image_id, *, registry: calls.append((image_id, registry)))
    backend.scan_registry_image('dashboard', f'{REPO}@{D2}')
    assert calls == [(LOCAL[f'{REPO}@{D2}'], True)]
    for releases in ([], [registry_release()], [registry_release(), registry_release(digest=D2)],
                     [{**registry_release(), 'previous': registry_release(digest=D2)}]):
        backend.discard_registry_image(f'{REPO}@{D2}', releases)
    assert removed == [f'{REPO}@{D2}'] * 2  # only when no registration pins it


def test_manifest_error_keeps_digest_another_registration_pins(manager):
    from tests.test_plugin_lifecycle import install
    install(manager)  # dashboard now pins IMAGE
    manager.backend.block['role'] = 'invalid'  # fails before the plugin name is known
    with pytest.raises(ValueError, match='role'):
        install(manager)
    assert getattr(manager.backend, 'discarded', []) == []


def test_failed_discard_never_replaces_the_install_error(manager, capsys):
    from tests.test_plugin_lifecycle import IMAGE, install

    def broken(image, releases):
        raise ValueError('Docker is down')
    manager.backend.discard_registry_image = broken
    manager.backend.preflight = lambda host: (_ for _ in ()).throw(ValueError('DNS is not ready'))
    with pytest.raises(ValueError, match='DNS is not ready'):
        install(manager)
    err = capsys.readouterr().err
    assert f'the refused image {IMAGE} could not be removed (ValueError: Docker is down)' in err
    last = manager.paths.audit_log.read_text().strip().splitlines()[-1]
    assert 'plugin.install' in last and 'failed' in last  # the failure is still recorded


@pytest.mark.parametrize('refusal', ['host', 'name', 'scan'])
def test_registry_install_refusal_discards_unpinned_pull(manager, refusal):
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    from tests.test_plugin_lifecycle import IMAGE, install
    if refusal == 'host':
        manager.backend.preflight = lambda host: (_ for _ in ()).throw(ValueError('A project already serves this UI host.'))
    elif refusal == 'name':
        manager.backend.block['name'] = 'other'
    else:
        manager.backend.scan_refusal = ProjectScanError('quarantinable (CVE-1)')
    with pytest.raises(ValueError):
        install(manager)
    assert manager.backend.discarded == [IMAGE]


def test_registry_reinstall_refusal_keeps_pinned_image(manager):
    from tests.test_plugin_lifecycle import install
    install(manager)
    manager.backend.preflight = lambda host: (_ for _ in ()).throw(ValueError('DNS is not ready'))
    with pytest.raises(ValueError):
        install(manager)
    assert getattr(manager.backend, 'discarded', []) == []


def test_unorderable_installed_version_refuses_with_root_reinstall(runner):
    run, backend = runner
    entries = run.store.entries()
    entries['dashboard']['release']['version'] = 'latest'
    run.store.write(entries)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and "records version 'latest'" in result['reason']
    assert f'sudo boxmunge-server plugin install {REPO} --version 1.1.0' in result['reason']
    assert not backend.verified


def test_incomplete_scan_suggests_retry(runner, monkeypatch):
    from boxmunge import plugin_redeploy as rd
    from boxmunge.commands.security_scan_plugins import PluginScanIncomplete
    run, _ = runner

    def scan(paths, name, image):
        raise PluginScanIncomplete('Plugin dashboard: incomplete scan: trivy db unavailable')
    monkeypatch.setattr(rd, 'scan_image', scan)
    result = run.run_request(REQUEST, os.getuid())
    assert result['status'] == 'refused' and 'did not complete' in result['reason']
    assert 'Retry plugin-update' in result['reason'] and 'fixed release' not in result['reason']
