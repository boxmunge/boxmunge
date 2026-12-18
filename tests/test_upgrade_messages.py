# SPDX-License-Identifier: Apache-2.0
"""Upgrade output distinguishes successful Compose applies from starts."""
from datetime import datetime, timezone, timedelta

import pytest

from boxmunge.commands import upgrade_cmd, upgrade_steps
from boxmunge.docker_containers import StartState
from boxmunge.docker import DockerError
from boxmunge.upgrade_exclusions import Exclusions


@pytest.mark.parametrize('changed', [False, True])
def test_upgrade_reports_only_observed_starts(paths, monkeypatch, capsys, changed):
    project = paths.project_dir('shop')
    project.mkdir(parents=True)
    monkeypatch.setattr(upgrade_steps, '_project_dirs', lambda p: [project])
    monkeypatch.setattr(upgrade_steps, 'is_blocked', lambda *a: None)
    monkeypatch.setattr(upgrade_steps, 'is_monitor_stopped', lambda *a: False)
    monkeypatch.setattr(upgrade_steps, 'compose_up_checked', lambda *a, **k: None)
    from boxmunge import docker_containers
    started = datetime(2026, 1, 1, tzinfo=timezone.utc)
    states = iter([
        {'shop-web-1': StartState('web', True, started)},
        {'shop-web-1': StartState('web', True, started + timedelta(seconds=int(changed)))},
    ])
    monkeypatch.setattr(docker_containers, 'start_states', lambda p: next(states))
    result = upgrade_cmd._restart(paths, 3, 6, {}, Exclusions())
    output = capsys.readouterr().out
    assert result.succeeded == ['shop']
    assert ('Restarted: shop' in output) is changed
    assert ('Unchanged (containers kept running): shop' in output) is not changed


def test_inspection_failure_does_not_claim_a_restart_or_skip_the_apply(paths, monkeypatch, capsys):
    project = paths.project_dir('shop')
    project.mkdir(parents=True)
    monkeypatch.setattr(upgrade_steps, '_project_dirs', lambda p: [project])
    monkeypatch.setattr(upgrade_steps, 'is_blocked', lambda *a: None)
    monkeypatch.setattr(upgrade_steps, 'is_monitor_stopped', lambda *a: False)
    calls = []
    monkeypatch.setattr(upgrade_steps, 'compose_up_checked', lambda *a, **k: calls.append('up'))
    from boxmunge import docker_containers
    def unavailable(p):
        raise DockerError('cannot inspect containers')
    monkeypatch.setattr(docker_containers, 'start_states', unavailable)
    result = upgrade_cmd._restart(paths, 3, 6, {}, Exclusions())
    output = capsys.readouterr()
    assert calls == ['up'] and result.succeeded == ['shop']
    assert 'Restarted: shop' not in output.out
    assert 'container changes could not be determined' in output.out
    assert 'cannot inspect containers' in output.err


def test_unchanged_stopped_containers_are_not_reported_as_kept_running(paths, monkeypatch, capsys):
    project = paths.project_dir('shop')
    project.mkdir(parents=True)
    monkeypatch.setattr(upgrade_steps, '_project_dirs', lambda p: [project])
    monkeypatch.setattr(upgrade_steps, 'is_blocked', lambda *a: None)
    monkeypatch.setattr(upgrade_steps, 'is_monitor_stopped', lambda *a: False)
    monkeypatch.setattr(upgrade_steps, 'compose_up_checked', lambda *a, **k: None)
    from boxmunge import docker_containers
    stopped = {'shop-init-1': StartState('init', False, datetime(2026, 1, 1, tzinfo=timezone.utc))}
    monkeypatch.setattr(docker_containers, 'start_states', lambda p: stopped)
    upgrade_cmd._restart(paths, 3, 6, {}, Exclusions())
    output = capsys.readouterr().out
    assert 'containers kept running' not in output
    assert 'container changes could not be determined' in output
