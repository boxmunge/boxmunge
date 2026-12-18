# SPDX-License-Identifier: Apache-2.0
"""Root runner scan records follow images that pass their startup checks."""
import os

import pytest

from boxmunge.cve.scan_state import read_scan_state
from tests.test_plugin_redeploy import NEW, OLD, REQUEST, runner as runner_fixture
from tests.test_plugin_supply_chain import (
    BASE, kev, scanner as scanner_fixture, source_plugin as source_plugin_fixture,
)

runner = runner_fixture
scanner = scanner_fixture
source_plugin = source_plugin_fixture
DEPLOY = {**REQUEST, 'bundle': 'bundle.tar.gz'}


@pytest.fixture
def recording_runner(runner, source_plugin, scanner, monkeypatch):
    from boxmunge import plugin_redeploy
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    monkeypatch.setattr(plugin_redeploy, 'scan_image', scan_plugin_image)
    return runner


def seed_scan(run, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    scan_one_project(run.paths, 'dashboard', kev=kev(), alerts=[])
    return run.paths.project_scan_state('dashboard').read_bytes()


def assert_recorded(run, image):
    state = read_scan_state(run.paths.project_scan_state('dashboard'))
    assert state is not None
    assert {d['image_ref'] for d in state['decisions']} == {image, BASE}
    assert state['basis'] == 'startup_images'
    assert not state['unscanned']


@pytest.mark.parametrize('prior_scan', [False, True])
def test_deploy_records_scan_after_healthy_start(recording_runner, scanner, monkeypatch, prior_scan):
    from boxmunge.health_checks import plugin_scan
    run, backend = recording_runner
    prior = seed_scan(run, monkeypatch) if prior_scan else None
    path = run.paths.project_scan_state('dashboard')
    def healthy(name, image):
        assert name == 'dashboard' and image == NEW and backend.running == NEW
        assert (path.read_bytes() if path.exists() else None) == prior
    backend.wait_healthy = healthy
    scanner.clear()
    result = run.run_request(DEPLOY, os.getuid())
    assert result['status'] == 'deployed', result
    assert_recorded(run, NEW)
    assert scanner == [NEW, BASE, NEW, BASE]
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: run.store.read())
    health = plugin_scan.check_plugin_scan(run.paths)
    assert health.status == 'ok', health.detail


def test_explicit_rollback_records_previous_image(recording_runner):
    run, backend = recording_runner
    assert run.run_request(DEPLOY, os.getuid())['status'] == 'deployed'
    result = run.run_request({**REQUEST, 'id': 'b' * 16, 'action': 'rollback'}, os.getuid())
    assert result['status'] == 'deployed', result
    assert backend.running == OLD
    assert_recorded(run, OLD)


def test_failed_health_check_records_successful_restoration(recording_runner):
    run, backend = recording_runner
    def healthy(name, image):
        if image == NEW:
            raise ValueError('new image health check failed')
    backend.wait_healthy = healthy
    result = run.run_request(DEPLOY, os.getuid())
    assert result['status'] == 'rolled_back', result
    assert backend.running == OLD
    assert_recorded(run, OLD)


@pytest.mark.parametrize('failure', ['incomplete_restore', 'failed_restore', 'refused_candidate'])
def test_failed_replacement_preserves_prior_scan(recording_runner, monkeypatch, failure):
    from boxmunge.commands import security_scan_core as core
    from boxmunge.cve.scanner import ScannerError
    run, backend = recording_runner
    prior = seed_scan(run, monkeypatch)
    path = run.paths.project_scan_state('dashboard')
    scan = core.scan_image
    def scan_image(ref, **kwargs):
        if (failure == 'refused_candidate' and ref == NEW
                or failure == 'incomplete_restore' and ref == OLD):
            raise ScannerError('scan unavailable')
        return scan(ref, **kwargs)
    monkeypatch.setattr(core, 'scan_image', scan_image)
    def healthy(name, image):
        assert path.read_bytes() == prior
        if image == NEW or failure == 'failed_restore':
            raise ValueError('image health check failed')
    backend.wait_healthy = healthy
    monkeypatch.setattr('boxmunge.notify.notify', lambda *a, **kw: True)
    result = run.run_request(DEPLOY, os.getuid())
    expected = {'incomplete_restore': 'rolled_back', 'failed_restore': 'failed',
                'refused_candidate': 'refused'}
    assert result['status'] == expected[failure], result
    assert path.read_bytes() == prior


def test_recovery_records_scan_after_interrupted_start(recording_runner, monkeypatch):
    run, backend = recording_runner
    prior = seed_scan(run, monkeypatch)
    class Crash(BaseException):
        pass
    def fault(step):
        if step == 'after_compose':
            raise Crash()
    run.fault = fault
    with pytest.raises(Crash):
        run.run_request(DEPLOY, os.getuid())
    assert run.paths.project_scan_state('dashboard').read_bytes() == prior
    run.fault = lambda step: None
    result = run.reconcile()
    assert result['status'] == 'deployed', result
    assert backend.running == NEW
    assert_recorded(run, NEW)


def test_scan_record_write_failure_is_visible(recording_runner, monkeypatch):
    import boxmunge.cve.scan_state as state
    run, backend = recording_runner
    def unwritable(*a, **kw):
        raise OSError('scan filesystem unavailable')
    monkeypatch.setattr(state, 'atomic_write_text', unwritable)
    result = run.run_request(DEPLOY, os.getuid())
    assert result['status'] == 'failed', result
    assert 'could not record the result' in result['reason']
    assert 'scan filesystem unavailable' in result['reason']
    assert backend.held
    assert not run.paths.project_scan_state('dashboard').exists()
