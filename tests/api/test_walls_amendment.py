# SPDX-License-Identifier: Apache-2.0
"""Support transitions and live plugin bindings share the screen lock."""
import ast
import json
import threading
from dataclasses import asdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from boxmunge.api import plugin_wall
from boxmunge.api.result import ActionError
from boxmunge.api.ui_api import UiService
from boxmunge.api.webauthn import VerificationError
from tests.api import test_walls as feature
from tests.api import test_plugin_authorization as shared

screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system


def _support_calls(source, file):
    calls = {'_write': set(), 'enable_for_create': set(), 'set_support': set()}
    tree = ast.parse(source)
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports[alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else alias.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                imports[alias.asname or alias.name] = (node.module or '')+'.'+alias.name
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for call in ast.walk(function):
            if not isinstance(call, ast.Call):
                continue
            name = ast.unparse(call.func)
            head, dot, tail = name.partition('.')
            name = imports.get(head, head) + (dot+tail if dot else '')
            for operation in calls:
                if name == 'boxmunge.api.plugin_wall.'+operation or file == 'api/plugin_wall.py' and name == operation:
                    calls[operation].add((file, function.name))
    return calls


@pytest.mark.guard
@pytest.mark.parametrize('source', [
    'import boxmunge.api.plugin_wall as support\ndef bad(): support._write(None, "x", "on")',
    'from boxmunge.api import plugin_wall as support\ndef bad(): support._write(None, "x", "on")',
    'from boxmunge.api.plugin_wall import _write as w\ndef bad(): w(None, "x", "on")',
])
def test_support_inventory_catches_aliased_private_writer(source):
    assert _support_calls(source, 'api/example.py')['_write'] == {('api/example.py', 'bad')}


@pytest.mark.guard
def test_support_writer_inventory():
    root = Path(__file__).parents[2] / 'src/boxmunge'
    writers = set()
    callers = set()
    root_callers = set()
    for file in root.rglob('*.py'):
        tree = ast.parse(file.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and node.value == 'walls-support':
                assert file == root / 'api/plugin_wall.py'
        calls = _support_calls(file.read_text(), file.relative_to(root).as_posix())
        writers.update(calls['_write'])
        callers.update(calls['enable_for_create'])
        root_callers.update(site[0] for site in calls['set_support'])
    assert writers == {('api/plugin_wall.py', 'set_support'), ('api/plugin_wall.py', 'enable_for_create')}
    assert callers == {('api/wall_operations.py', 'execute'), ('api/wall_operator.py', 'create')}
    assert root_callers == {'commands/plugin_cmd.py'}


@pytest.mark.parametrize('operator', [False, True])
def test_create_never_replaces_root_denial(screens, paths, operator):
    approved = feature.approval(screens)
    plugin_wall.set_support(paths, 'dashboard', False)
    message = 'Root switched status screens off for dashboard. Root command: sudo boxmunge-server plugin wall dashboard on'
    with pytest.raises((ActionError, VerificationError), match=message):
        if operator:
            from boxmunge.api.wall_operator import call
            credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
            call(paths, 'walls.create', json.dumps({'plugin': 'dashboard', 'credential': credential, **feature.PARAMS}))
        else:
            screens[0].invoke('walls.create', feature.PARAMS, shared.PLUGIN, approval=approved)
    assert plugin_wall.read(paths, 'dashboard') == 'denied'
    assert feature.store(paths).listing() == []


def paired(screens):
    created = feature.create(screens)
    code = parse_qs(urlsplit(created['url']).query)['code'][0]
    service = UiService(screens[1])
    return service, created, code


@pytest.mark.parametrize('change', ['host', 'removed', 'denied', 'absent', 'inactive', 'reassigned'])
@pytest.mark.parametrize('operation', ['wall.check', 'wall.exchange'])
def test_orphaned_screen_is_inert(screens, paths, change, operation):
    service, _, code = paired(screens)
    params = {'host': 'ui.example.com', 'address': '203.0.113.9'}
    if operation == 'wall.check':
        params['session'] = service.call('wall.exchange', {**params, 'code': code})['session']
    else:
        params['code'] = code
    doc = screens[-1]
    if change == 'host':
        doc['plugins']['dashboard']['host'] = 'new.example.com'
    elif change == 'removed':
        del doc['plugins']['dashboard']
    elif change == 'inactive':
        doc['plugins']['dashboard']['phase'] = 'removing'
    elif change == 'reassigned':
        entry = doc['plugins'].pop('dashboard')
        doc['plugins']['other'] = entry
        plugin_wall.set_support(paths, 'dashboard', True)
        # Root's alternate registration is published before its support is enabled.
    elif change == 'absent':
        plugin_wall.path(paths, 'dashboard').unlink()
    else:
        plugin_wall.path(paths, 'dashboard').write_text('{"state":"denied"}')
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    if change == 'reassigned':
        plugin_wall.set_support(paths, 'other', True)
    with pytest.raises((VerificationError, ActionError)):
        service.call(operation, params)
    walls = feature.store(paths)
    with pytest.raises(VerificationError):
        if operation == 'wall.check':
            walls.check(params['session'], params['host'], '203.0.113.9')
        else:
            walls.exchange(params['code'], params['host'], '203.0.113.9')


@pytest.mark.parametrize('transition', ['remove', 'host'])
def test_lifecycle_cleanup_holds_walls_lock_after_grant_write(paths, monkeypatch, transition):
    from tests.test_plugin_lifecycle import manager, install
    from boxmunge.api.sessions import Sessions
    from boxmunge.api.wall_sessions import WallSessions
    manager = manager.__wrapped__(paths, monkeypatch)
    install(manager)
    plugin_wall.set_support(paths, 'dashboard', True)
    (paths.config / 'ui-state/ui-sessions.json').touch()
    events = []
    def owner_end(self, host):
        entry = manager.store.entries()['dashboard']
        assert entry['phase'] == ('removing' if transition == 'remove' else 'installing')
        assert entry['host'] == ('ui.example.com' if transition == 'remove' else 'new.example.com')
        def competing_lock():
            with pytest.raises(VerificationError, match='busy'):
                with WallSessions.live(paths).locked():
                    pytest.fail('cleanup released the walls lock')
        with ThreadPoolExecutor(1) as pool:
            pool.submit(competing_lock).result(timeout=1)
        events.append('owners')
    def wall_end(self, host, reason):
        assert events == ['owners']
        events.append('screens')
    monkeypatch.setattr(Sessions, 'end_host', owner_end)
    monkeypatch.setattr(WallSessions, '_end_host', wall_end)
    if transition == 'remove':
        manager.remove('dashboard')
    else:
        install(manager, host='new.example.com')
    assert events == ['owners', 'screens']


@pytest.mark.parametrize('transition', ['remove', 'host'])
@pytest.mark.parametrize('operation', ['create', 'exchange'])
def test_lifecycle_races_screen_mutation(screens, paths, monkeypatch, transition, operation):
    from boxmunge.api.wall_sessions import WallSessions
    from tests.test_plugin_lifecycle import manager, install, IDENTITY
    doc = screens[-1]
    doc['plugins']['dashboard']['release']['publisher'] = asdict(IDENTITY)
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    service, _, code = paired(screens)
    approved = feature.approval(screens) if operation == 'create' else None
    manager = manager.__wrapped__(paths, monkeypatch)
    entered, release, published = threading.Event(), threading.Event(), threading.Event()
    method = '_create' if operation == 'create' else '_secret'
    original = getattr(WallSessions, method)
    def pause(self, *args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(self, *args, **kwargs)
    monkeypatch.setattr(WallSessions, method, pause)
    write = manager.store.write
    def observe(entries):
        write(entries)
        if entries.get('dashboard', {}).get('phase') in ('removing', 'installing'):
            published.set()
    monkeypatch.setattr(manager.store, 'write', observe)
    def mutate():
        if operation == 'create':
            return screens[0].invoke('walls.create', feature.PARAMS, shared.PLUGIN, approval=approved)
        return service.call('wall.exchange', {'host': 'ui.example.com', 'code': code, 'address': '203.0.113.9'})
    with ThreadPoolExecutor(2) as pool:
        mutation = pool.submit(mutate)
        assert entered.wait(3)
        cleanup = pool.submit(manager.remove, 'dashboard') if transition == 'remove' else pool.submit(install, manager, host='new.example.com')
        try:
            assert published.wait(3)
            assert not cleanup.done()
        finally:
            release.set()
        try:
            mutation.result(timeout=3)
        except ActionError:
            # The invoker also checks the grant after the inline mutation.
            pass
        cleanup.result(timeout=3)
    assert feature.store(paths).listing() == []


def test_help_explains_teardown_loses_root_denial():
    from boxmunge.commands.usage_plugins import PLUGIN_USAGE
    assert 'ui teardown' in PLUGIN_USAGE['plugin']
    assert 'denial' in PLUGIN_USAGE['plugin'] and 'ui-state' in PLUGIN_USAGE['plugin']


def test_screen_records_bind_plugin(screens, paths):
    created = feature.create(screens)
    assert feature.store(paths).get(created['id']).get('plugin') == 'dashboard'


def test_migration_refusal_names_screen_state_and_teardown(paths):
    from boxmunge.userns.ui_state import require_no_ui_state
    from boxmunge.userns.preflight import PreflightRefused
    plugin_wall._write(paths, 'dashboard', 'denied')
    with pytest.raises(PreflightRefused, match='screen state.*ui teardown'):
        require_no_ui_state(paths)
