# SPDX-License-Identifier: Apache-2.0
"""Health reports visible runner state and missing source admission promptly."""
from types import SimpleNamespace

import pytest

from boxmunge.health_checks import plugin_runner, plugin_scan
from tests.test_plugin_redeploy import OLD


@pytest.mark.parametrize('state,status', [('active', 'skip'), ('failed', 'error')])
def test_deploy_runner_health_retains_visible_unit_state(paths, monkeypatch, state, status):
    monkeypatch.setattr(plugin_runner.os, 'geteuid', lambda: 1000)
    def private(path):
        raise PermissionError('root-only directory')
    monkeypatch.setattr(plugin_runner, '_entries', private)
    check = plugin_runner.check_plugin_runner(paths, show=lambda: {
        plugin_runner.PATH_UNIT: {'ActiveState': state}})
    assert check.status == status
    if status == 'skip':
        assert 'active' in check.detail and 'sudo boxmunge-server health' in check.detail
        assert 'reset-failed' not in check.detail


def test_root_runner_permission_failure_still_warns(paths, monkeypatch):
    monkeypatch.setattr(plugin_runner.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(plugin_runner, '_entries', lambda _: (_ for _ in ()).throw(PermissionError('denied')))
    check = plugin_runner.check_plugin_runner(paths, show=lambda: {
        plugin_runner.PATH_UNIT: {'ActiveState': 'active'}})
    assert check.status == 'warn' and 'denied' in check.detail


def test_missing_admission_warns_before_heal_even_with_clear_scan(paths, monkeypatch):
    from datetime import datetime, timezone
    from boxmunge.cve.scan_state import write_scan_state
    from boxmunge.cve.policy import ProjectDecision
    monkeypatch.setattr(plugin_scan, 'installed', lambda _: {
        'dashboard': SimpleNamespace(release={'kind': 'source', 'image_id': OLD})})
    # A current fleet scan does not stand in for a missing admission record.
    now = datetime.now(timezone.utc)
    write_scan_state(paths.project_scan_state('dashboard'), decisions=(
        ProjectDecision('dashboard', OLD, (), False, False, now),), scanned_at=now)
    check = plugin_scan.check_plugin_scan(paths)
    assert check.status == 'warn'
    assert 'dashboard: admitted image unknown' in check.detail
    assert 'sudo boxmunge-server plugin heal' in check.detail

