# SPDX-License-Identifier: Apache-2.0
"""Production's admin warning observes container state without socket access."""
from types import SimpleNamespace

import pytest

from boxmunge.docker_run import DockerError


@pytest.mark.parametrize('change', ['stable', 'restarts', 'restarting', 'exited', 'replaced', 'missing', 'docker-error'])
def test_admin_container_window(monkeypatch, capsys, change):
    from boxmunge import admin_startup as startup
    now = [0.0]
    calls = []
    def run(argv, **kwargs):
        calls.append(argv)
        assert kwargs['timeout'] <= 20
        assert argv[:2] == ['docker', 'inspect']
        assert argv[-1] == 'shop-admin-1'
        state = 'running'
        restarts = 7  # Historical restarts do not fail a stable redeploy.
        identity = 'container-id'
        if now[0] >= 1:
            if change == 'restarts':
                restarts += 1
            elif change in ('restarting', 'exited'):
                state = change
            elif change == 'replaced':
                identity = 'replacement-id'
        if change == 'docker-error':
            raise DockerError('daemon unavailable')
        return SimpleNamespace(stdout=f'{identity} {state} {str(state == "restarting").lower()} {restarts}\n')
    inventory = SimpleNamespace(services=lambda _: {} if change == 'missing' else {'admin': ['shop-admin-1']})
    monkeypatch.setattr(startup, 'running_inventory', lambda *a, **kw: inventory)
    monkeypatch.setattr(startup, 'docker_run', run)
    startup.warn_unstable_admin('shop', {'admin': {'service': 'admin'}},
        wait=lambda p, s: startup.wait_running(p, s, clock=lambda: now[0],
                                              sleep=lambda delay: now.__setitem__(0, now[0] + delay)))
    text = capsys.readouterr().err
    if change == 'stable':
        assert text == ''
        assert now[0] == 20
        assert len(calls) > 2
    else:
        assert 'WARNING: admin service admin did not stay up; see boxmunge logs shop admin' in text
        if change == 'docker-error':
            assert 'daemon unavailable' in text


def test_no_admin_does_not_wait():
    from boxmunge.admin_startup import warn_unstable_admin
    warn_unstable_admin('shop', {}, wait=lambda *a: pytest.fail('no admin: no wait'))


@pytest.mark.parametrize('admin', [False, True])
def test_deploy_warns_before_success_and_keeps_status(paths, monkeypatch, capsys, admin):
    from boxmunge.commands import deploy
    from boxmunge import admin_startup
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    manifest = {'admin': {'service': 'admin'}} if admin else {}
    monkeypatch.setattr(deploy, 'is_quarantined', lambda *a: False)
    monkeypatch.setattr(deploy.deploy_handover, 'pending', lambda *a: False)
    monkeypatch.setattr(deploy, 'print_project_name_reuse_notices', lambda *a: None)
    monkeypatch.setattr(deploy, '_start', lambda *a: True)
    monkeypatch.setattr(deploy, '_verify', lambda *a: 0)
    monkeypatch.setattr(deploy, 'record_deploy_state', lambda *a, **kw: None)
    monkeypatch.setattr(deploy, 'update_consent_snapshot', lambda *a: None)
    monkeypatch.setattr('boxmunge.webhooks.webhook_safe', lambda *a, **kw: None)
    def failing_wait(*args):
        assert admin
        print('checked admin container')
        raise ValueError('restarting')
    monkeypatch.setattr(admin_startup, 'wait_running', failing_wait)
    assert deploy.replace_release('shop', paths, manifest, 'ref', None,
                                  digests=ReleaseDigests({}, {})) == 0
    captured = capsys.readouterr()
    assert 'deployed successfully' in captured.out
    assert ('WARNING: admin service admin did not stay up' in captured.err) == admin
    if admin:
        assert captured.out.index('checked admin container') < captured.out.index('deployed successfully')
