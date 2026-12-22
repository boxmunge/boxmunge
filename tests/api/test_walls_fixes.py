# SPDX-License-Identifier: Apache-2.0
"""Status screen sandbox, browser recovery and cross-plugin execution checks."""
import json
import os
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError
from boxmunge.api.webauthn import VerificationError
from tests.api.test_walls import PARAMS, approval, create, store
from tests.api import test_walls as feature
from tests.api import test_plugin_authorization as shared


screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system


def test_apid_writes_stay_in_service_writable_paths(screens, paths, monkeypatch):
    import errno
    import os
    from pathlib import Path
    from boxmunge.api.wall_operator import call
    from boxmunge.api import plugin_wall
    opened = {}
    original = os.open
    writes = []
    def sandbox_open(file, flags, mode=0o777, *, dir_fd=None):
        file = Path(file)
        resolved = file if file.is_absolute() else opened.get(dir_fd, Path.cwd()) / file
        if flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC):
            writes.append(resolved)
            if resolved.is_relative_to(paths.config) and not resolved.is_relative_to(paths.config / 'ui-state'):
                raise OSError(errno.EROFS, 'Read-only file system', str(resolved))
        fd = original(file, flags, mode, dir_fd=dir_fd)
        opened[fd] = resolved
        return fd
    monkeypatch.setattr(os, 'open', sandbox_open)
    result = create(screens)
    for action, params in [('walls.extend', {'id': result['id'], 'days': 90}),
                           ('walls.end', {'id': result['id']})]:
        screens[0].invoke(action, params, shared.PLUGIN, approval=approval(screens, action, params))
    credential = screens[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    result = call(paths, 'walls.create', json.dumps({'plugin': 'dashboard', 'credential': credential, **PARAMS}))
    call(paths, 'walls.extend', json.dumps({'id': result['id'], 'days': 7}))
    call(paths, 'walls.revoke', result['id'])
    assert plugin_wall.path(paths, 'dashboard').is_relative_to(paths.config / 'ui-state')
    assert writes and store(paths).listing() == []
    assert all(any(file.is_relative_to(root) for root in (paths.state, paths.logs, paths.config / 'ui-state'))
               for file in writes)


def test_nonroot_health_skips_even_when_private_store_cannot_be_read(paths, monkeypatch):
    import os
    from boxmunge.health_checks.walls import check_walls
    from boxmunge.commands.health_cmd import run_guarded
    from boxmunge import ui_config
    monkeypatch.setattr(ui_config, 'configured', lambda _: True)
    monkeypatch.setattr(os, 'geteuid', lambda: 1000)
    check = check_walls(paths)
    assert check.status == 'skip' and "root's health timer checks it" in check.detail
    assert run_guarded('ui-walls', lambda: check_walls(paths), paths).status == 'skip'


@pytest.mark.parametrize('action', ['walls.extend', 'walls.end'])
def test_approval_prompt_uses_stored_label_and_layout(screens, paths, action):
    from boxmunge.api.plan_text import describe
    result = create(screens)
    params = {'id': result['id'], **({'days': 30} if action == 'walls.extend' else {})}
    approved = approval(screens, action, params)
    payload = screens[1].ceremonies.pending(approved['approval_id'], 'approve')['payload']
    assert payload['params']['label'] == 'Office TV'
    assert payload['params']['layout'] == 'office'
    text = describe(action, payload['params'], payload['plan'])
    assert "'Office TV'" in text and "layout 'office'" in text and result['id'] not in text


def test_busy_status_screen_lock_refuses_promptly(screens, paths):
    import threading
    from boxmunge.api import root_state, wall_operations
    from boxmunge.api.plugin_grants import PluginGrants
    entered, release = threading.Event(), threading.Event()
    walls = store(paths)
    grant = PluginGrants(paths, owner=root_state.OWNER).get('dashboard')
    def hold():
        with root_state.lock(walls.lock):
            entered.set()
            assert release.wait(3)
    with ThreadPoolExecutor(2) as pool:
        held = pool.submit(hold)
        assert entered.wait(1)
        try:
            def request():
                with pytest.raises(VerificationError, match='Status screens are busy.*try again'):
                    wall_operations.canonical_params('walls.create', PARAMS, paths, grant)
            pool.submit(request).result(timeout=.5)
        finally:
            release.set()
        held.result(timeout=1)


def test_host_change_ends_screens_before_old_host_is_reused(paths, monkeypatch):
    from tests.test_plugin_lifecycle import manager, install
    from boxmunge.api import plugin_wall
    from boxmunge.api.ui_api import UiService
    from boxmunge.api.plugin_grants import PluginGrants
    manager = manager.__wrapped__(paths, monkeypatch)
    install(manager)
    plugin_wall.set_support(paths, 'dashboard', True)
    walls = store(paths)
    record = walls.create('key', 'ui.example.com', 'office', None, 'Office', 30, plugin='dashboard')
    secret = walls.exchange(record['code'], 'ui.example.com', '203.0.113.9')
    install(manager, host='new.example.com')
    assert walls.listing() == []
    assert 'plugin host changed' in paths.audit_log.read_text()
    manager.backend.block['name'] = 'other'
    manager.backend.artifact = lambda *a: {'image': 'image', 'manifest': {
        'schema_version': 3, 'project': 'other', 'plugin': manager.backend.block}}
    install(manager, host='ui.example.com')
    plugin_wall.set_support(paths, 'other', True)
    service = UiService(SimpleNamespace(paths=paths, ceremonies=None, sessions=None,
        grants=PluginGrants(paths, owner=os.getuid())))
    with pytest.raises(VerificationError):
        service.call('wall.check', {'host': 'ui.example.com', 'session': secret, 'address': '203.0.113.9'})


@pytest.mark.parametrize('action', ['walls.extend', 'walls.end'])
def test_two_plugins_cannot_use_each_others_screens(screens, paths, action, monkeypatch):
    other = Principal.plugin('other')
    invoker = screens[0]
    doc = screens[-1]
    doc['plugins']['other'] = {**doc['plugins']['dashboard'], 'uid': 62001, 'host': 'other.example.com'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    record = create(screens)
    own_params = {**PARAMS, 'label': 'Other TV'}
    own = invoker.invoke('walls.create', own_params, other,
        approval=approval(screens, params=own_params, principal=other)).data
    params = {'id': record['id'], **({'days': 30} if action == 'walls.extend' else {})}
    with pytest.raises(VerificationError, match='another dashboard host'):
        screens[1].ceremonies.request_approval(other, action, params)
    # Change the target only after B's own approval has been consumed.
    own_params = {**params, 'id': own['id']}
    approved = approval(screens, action, own_params, principal=other)
    run = invoker._run
    def changed(operation, values, principal, **kwargs):
        return run(operation, {**values, 'id': record['id']}, principal, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(invoker, '_run', changed)
        with pytest.raises(ActionError, match='another dashboard host'):
            invoker.invoke(action, own_params, other, approval=approved)
    walls = store(paths)
    # The mutation boundary independently enforces the host even under its lock.
    from boxmunge.api import root_state
    with root_state.lock(walls.lock):
        with pytest.raises(VerificationError, match='another dashboard host'):
            if action == 'walls.extend':
                walls._extend(record['id'], 30, host='other.example.com')
            else:
                walls._revoke(record['id'], host='other.example.com')
    invoker.invoke('walls.end', {'id': 'all'}, other,
        approval=approval(screens, 'walls.end', {'id': 'all'}, principal=other))
    assert [r['id'] for r in walls.listing()] == [record['id']]


def test_project_deployment_does_not_block_status_screen_approval(screens, paths):
    from boxmunge.fileutil import project_lock
    with project_lock('myapp', paths):
        assert approval(screens, params={**PARAMS, 'project': 'myapp'})


def test_unknown_root_revoke_explains_how_to_find_ids(paths):
    with pytest.raises(VerificationError, match='Unknown status screen id; see ui walls list'):
        store(paths).revoke('f'*64)


def test_root_create_requires_ui_role(system, paths):
    from boxmunge.api.wall_operator import call
    credential = system[1].ceremonies.keys.listing_for_gate()[0]['credential_id']
    with pytest.raises(VerificationError, match='UI-role'):
        call(paths, 'walls.create', json.dumps({'plugin': 'dashboard', 'credential': credential, **PARAMS}))


@pytest.mark.parametrize('action', ['walls.create', 'walls.extend', 'walls.end'])
def test_busy_lock_times_out_inline_execution(screens, paths, action):
    from boxmunge.api import root_state, wall_operations
    ctx = SimpleNamespace(paths=paths, principal=shared.PLUGIN)
    def execute():
        with pytest.raises(ActionError, match='Status screens stayed busy.*Nothing was changed.*approval was consumed'):
            wall_operations.execute(action, {}, ctx)
    with ThreadPoolExecutor(1) as pool:
        with root_state.lock(store(paths).lock):
            future = pool.submit(execute)
            future.result(timeout=3)
