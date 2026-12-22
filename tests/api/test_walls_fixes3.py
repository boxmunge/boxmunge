# SPDX-License-Identifier: Apache-2.0
"""Operator remedies and screen capacity are checked before asking for approval."""
import json

import pytest

from boxmunge.api.result import ActionError, remote_error
from boxmunge.api.webauthn import VerificationError
from tests.api import test_plugin_authorization as shared
from tests.api import test_walls as feature

screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system
CAP = 'This box has 16 status screens. End one before creating another.'


def fill(screens, paths, count):
    credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    walls = feature.store(paths)
    for _ in range(count):
        walls.create(credential, 'ui.example.com', 'office', None, 'Office', 30, plugin='dashboard')


@pytest.fixture
def operator(screens, monkeypatch):
    from boxmunge.api import app_worker
    from boxmunge.api.local_rpc import Operator
    invoker = screens[0]
    app = app_worker.AppWorkerApiApp(invoker, app_worker.AppWorkerService(invoker, None, 1000))
    monkeypatch.setattr(app_worker.socket, 'SO_PEERCRED', 17, raising=False)
    monkeypatch.setattr(app_worker, '_peer_credentials', lambda _: (123, 0, 0))

    class Wire:
        def call(self, operation, fields):
            status, response = app.handle_connection('POST', '/v1/local/'+operation,
                                                     json.dumps(fields).encode(), object())
            response = json.loads(json.dumps(response))
            if status != 200:
                raise remote_error(response['error'], 'Request refused.')
            return response['data']
    return Operator(Wire())


@pytest.mark.parametrize('case,message', [
    ('cap', CAP),
    ('unknown', 'Unknown status screen id; see ui walls list.'),
    ('ended', 'This status screen has ended. Create a new one.'),
    ('days', 'Choose 7, 30, 90 or 365 days for this status screen.'),
    ('denied', 'Root switched status screens off for dashboard. Root command: '
               'sudo boxmunge-server plugin wall dashboard on'),
    ('fields', 'Extend a status screen with its id and days.'),
])
def test_operator_receives_refusal_message(screens, paths, operator, case, message):
    from boxmunge.api import plugin_wall
    credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    operation, value = 'create', json.dumps({'plugin': 'dashboard', 'credential': credential, **feature.PARAMS})
    if case == 'cap':
        fill(screens, paths, 16)
    elif case == 'unknown':
        operation, value = 'revoke', '0'*64
    elif case == 'ended':
        operation, value = 'extend', json.dumps({'id': '0'*64, 'days': 30})
    elif case == 'days':
        operation, value = 'extend', json.dumps({'id': '0'*64, 'days': 14})
    elif case == 'denied':
        plugin_wall.set_support(paths, 'dashboard', False)
    elif case == 'fields':
        operation, value = 'extend', '{}'
    with pytest.raises(ActionError) as exc:
        operator.walls(operation, value)
    assert str(exc.value) == message
    assert exc.value.code.value == ('invalid_params' if case == 'fields' else 'approval_invalid')
    assert exc.value.details is None


def test_cli_prints_operator_refusal_without_traceback(screens, paths, operator, monkeypatch, capsys):
    from boxmunge.commands import ui_cmd, ui_walls
    monkeypatch.setattr(ui_walls.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(ui_walls, 'Operator', lambda: operator)
    monkeypatch.setattr(ui_cmd, 'BoxPaths', lambda: paths)
    monkeypatch.setattr('boxmunge.ui_config.configured', lambda _: True)
    with pytest.raises(SystemExit) as exc:
        ui_cmd.cmd_ui(['walls', 'revoke', '0'*64])
    assert exc.value.code == 1
    output = capsys.readouterr()
    assert output.out == ''
    assert output.err == 'ERROR: Unknown status screen id; see ui walls list.\n'


def test_capacity_refuses_approval_before_passkey(screens, paths):
    fill(screens, paths, 16)
    ceremonies = screens[1].ceremonies
    before = ceremonies._read()
    with pytest.raises((VerificationError, ActionError), match=CAP):
        ceremonies.request_approval(shared.PLUGIN, 'walls.create', feature.PARAMS)
    assert ceremonies._read() == before
    assert len(feature.store(paths).listing()) == 16


def test_capacity_is_rechecked_after_approval_consumption(screens, paths, monkeypatch):
    fill(screens, paths, 15)
    approved = feature.approval(screens)
    invoker = screens[0]
    run = invoker._run

    def after_consumption(*args, **kwargs):
        assert approved['approval_id'] not in screens[1].ceremonies._read()
        fill(screens, paths, 1)
        return run(*args, **kwargs)

    monkeypatch.setattr(invoker, '_run', after_consumption)
    with pytest.raises(ActionError, match=CAP):
        invoker.invoke('walls.create', feature.PARAMS, shared.PLUGIN, approval=approved)
    assert len(feature.store(paths).listing()) == 16


@pytest.mark.parametrize('configured', [False, True])
def test_cli_list_checks_ui_setup_before_contacting_worker(paths, monkeypatch, capsys, configured):
    from boxmunge.commands import ui_cmd, ui_walls
    from boxmunge import ui_config
    monkeypatch.setattr(ui_walls.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(ui_cmd, 'BoxPaths', lambda: paths)
    assert not ui_config.configured(paths)
    if configured:
        # Even broken UI configuration counts as set up, as for health.
        (paths.config / 'ui.json').write_text('broken')
    calls = []

    class LocalOperator:
        def walls(self, *args):
            calls.append(args)
            return {'walls': []}

    monkeypatch.setattr(ui_walls, 'Operator', LocalOperator)
    if configured:
        ui_cmd.cmd_ui(['walls', 'list'])
        assert calls == [('list',)]
        assert capsys.readouterr().out == 'No status screens.\n'
    else:
        with pytest.raises(SystemExit) as exc:
            ui_cmd.cmd_ui(['walls', 'list'])
        assert exc.value.code == 1
        assert calls == []
        assert capsys.readouterr().err == 'ERROR: UI is not set up.\n'
