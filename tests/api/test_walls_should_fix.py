# SPDX-License-Identifier: Apache-2.0
"""Screen changes tolerate polling and retain risk-reducing owner controls."""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from boxmunge.api import root_state
from boxmunge.api.result import ActionError
from tests.api import test_walls as feature
from tests.api import test_plugin_authorization as shared

screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system


@pytest.mark.parametrize('timeout', [False, True])
def test_execution_waits_after_approval_is_consumed(screens, paths, monkeypatch, timeout):
    invoker, auth = screens[:2]
    approved = feature.approval(screens)
    entered, release = threading.Event(), threading.Event()
    walls = feature.store(paths)
    run = invoker._run

    def poll():
        with root_state.lock(walls.lock):
            entered.set()
            assert release.wait(5)

    with ThreadPoolExecutor(2) as pool:
        def after_consumption(*args, **kwargs):
            assert approved['approval_id'] not in auth.ceremonies._read()
            pool.submit(poll)
            assert entered.wait(1)
            return run(*args, **kwargs)
        monkeypatch.setattr(invoker, '_run', after_consumption)
        future = pool.submit(invoker.invoke, 'walls.create', feature.PARAMS, shared.PLUGIN, approval=approved)
        try:
            assert entered.wait(2)
            if timeout:
                started = time.monotonic()
                with pytest.raises(ActionError, match='Nothing was changed.*approval was consumed.*fresh approval'):
                    future.result(timeout=4)
                assert 1.5 <= time.monotonic() - started < 3.5
            else:
                # An ordinary poll releases well inside the bounded wait.
                assert not future.done()
                assert not release.wait(.1)
                release.set()
                assert future.result(timeout=3).data['id']
        finally:
            release.set()
    assert approved['approval_id'] not in auth.ceremonies._read()
    assert len(walls.listing()) == (0 if timeout else 1)


def test_preconsumption_busy_check_keeps_approval(screens, paths):
    approved = feature.approval(screens)
    with ThreadPoolExecutor(1) as pool:
        with root_state.lock(feature.store(paths).lock):
            future = pool.submit(screens[0].invoke, 'walls.create', feature.PARAMS, shared.PLUGIN, approval=approved)
            with pytest.raises(ActionError, match='busy'):
                future.result(timeout=.5)
    assert approved['approval_id'] in screens[1].ceremonies._read()


def test_end_survives_loss_of_project_visibility(screens, paths):
    params = {**feature.PARAMS, 'project': 'myapp'}
    created = screens[0].invoke('walls.create', params, shared.PLUGIN,
                                approval=feature.approval(screens, params=params)).data
    policy = paths.config / 'plugin-policy.yml'
    policy.write_text('version: 1\nplatform_reads: [status.get]\n')
    policy.chmod(0o644)
    for operation, values in [('walls.create', params), ('walls.extend', {'id': created['id'], 'days': 30})]:
        with pytest.raises(ActionError, match='cannot read the status screen project'):
            feature.approval(screens, operation, values)
    end = {'id': created['id']}
    screens[0].invoke('walls.end', end, shared.PLUGIN, approval=feature.approval(screens, 'walls.end', end))
    assert feature.store(paths).listing() == []


@pytest.mark.parametrize('operation', ['create', 'extend'])
@pytest.mark.parametrize('days', ['abc', '7.5', '0', '-7', '31', '', '7.0'])
def test_cli_lifetime_errors_are_one_line(paths, monkeypatch, capsys, operation, days):
    from boxmunge.commands import ui_walls
    monkeypatch.setattr(ui_walls.os, 'geteuid', lambda: 0)
    class NoCalls:
        def walls(self, *args):
            pytest.fail('invalid lifetime reached apid')
    monkeypatch.setattr(ui_walls, 'Operator', NoCalls)
    args = ([operation, 'dashboard', '--layout', 'office', '--label', 'Office', '--credential', 'key']
            if operation == 'create' else [operation, 'screen-id'])
    with pytest.raises(SystemExit) as exc:
        ui_walls.run([*args, '--days', days], paths)
    assert exc.value.code == 2
    output = capsys.readouterr()
    assert output.out == ''
    assert output.err == 'ERROR: --days must be 7, 30, 90 or 365 (365 only for a screen limited to your networks).\n'
