# SPDX-License-Identifier: Apache-2.0
"""walls.list: a UI-role dashboard lists only its own live screens on a session proof."""
import pytest

from boxmunge.api.principal import Tier
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.risk import Risk
from boxmunge.api.sessions import make_proof
from tests.api import test_plugin_authorization as shared
from tests.api import test_walls as walls_tests
from tests.api.test_walls import approval, create, store

system = shared.system
screens = walls_tests.screens
screen_keys = walls_tests.screen_keys
ROW_KEYS = {'id', 'label', 'layout', 'project', 'created', 'expires', 'last_seen', 'allow', 'displays'}


def listing(system, proof=None):
    invoker, _, _, session, _ = system
    proof = proof or make_proof(shared.KEY, session, 'dashboard')
    return invoker.invoke('walls.list', {}, shared.PLUGIN, session_proof=proof).data


def test_registered_as_low_risk_ui_role_session_read(screens):
    from boxmunge.api.plans import PLUGIN_READY
    from boxmunge.api.plugin_permissions import OPERATION_NEEDS
    from boxmunge.api.security_ceremony import INLINE_CEREMONIES, SESSION_CALLS, WALL_OPERATIONS
    from boxmunge.plugin_policy import BOX_WIDE_ACTIONS, SECURITY_OPERATIONS, UI_ROLE_OPERATIONS
    action = screens[0]._registry.get('walls.list')
    assert action.tier is Tier.OBSERVE and action.risk is Risk.LOW and not action.job
    assert UI_ROLE_OPERATIONS['walls.list'] == 'ui'
    assert 'walls.list' in SESSION_CALLS & INLINE_CEREMONIES & BOX_WIDE_ACTIONS
    # Not passkey-gated, not plan-backed, never reachable through a security flag.
    assert 'walls.list' not in WALL_OPERATIONS | PLUGIN_READY | SECURITY_OPERATIONS | set(OPERATION_NEEDS)


def test_lists_own_screens_without_secrets_and_with_security_flag_off(screens, paths):
    from boxmunge.api.plugin_permissions import enforce
    invoker, auth = screens[0], screens[1]
    grant = auth.grants.get('dashboard')
    with pytest.raises(ActionError) as refused:
        enforce(paths, grant, 'security.summary', {})
    assert refused.value.code is ErrorCode.FORBIDDEN
    assert listing(screens) == {'walls': [], 'support': 'unset'}
    record = create(screens)
    result = listing(screens)
    assert result['support'] == 'on' and len(result['walls']) == 1
    row = result['walls'][0]
    assert set(row) == ROW_KEYS
    assert row['id'] == record['id'] and row['label'] == 'Office TV' and row['layout'] == 'office'
    assert row['project'] is None and row['last_seen'] % 60 == 0 and row['created'] < row['expires']
    stored = store(paths)._read()
    text = repr(result)
    assert stored['walls'][record['id']]['credential'] not in text
    assert not any(code in text for code in stored['codes'])
    assert 'code=' not in text and 'ui.example.com' not in text
    assert set(invoker._registry.get('walls.list').result['properties']['walls']['items']['required']) == ROW_KEYS


def test_denied_support_reported_with_no_screens(screens, paths):
    from boxmunge.api import plugin_wall
    create(screens)
    plugin_wall.set_support(paths, 'dashboard', False)
    assert listing(screens) == {'walls': [], 'support': 'denied'}


def test_other_hosts_screens_are_invisible(screens, paths):
    record = create(screens)
    walls = store(paths)
    credential = walls._read()['walls'][record['id']]['credential']
    walls.create(credential, 'other.example.com', 'lobby', None, 'Lobby', 30, plugin='other')
    assert len(walls.listing()) == 2
    assert [row['id'] for row in listing(screens)['walls']] == [record['id']]


def test_ended_screens_are_not_listed(screens, paths):
    first, second = create(screens), create(screens)
    assert {row['id'] for row in listing(screens)['walls']} == {first['id'], second['id']}
    params = {'id': first['id']}
    screens[0].invoke('walls.end', params, shared.PLUGIN, approval=approval(screens, 'walls.end', params))
    assert [row['id'] for row in listing(screens)['walls']] == [second['id']]
    store(paths).revoke(second['id'], reason='root')
    assert listing(screens)['walls'] == []


def test_needs_fresh_session_proof_and_no_approval(screens):
    invoker, _, _, session, _ = screens
    with pytest.raises(ActionError):
        invoker.invoke('walls.list', {}, shared.PLUGIN)
    proof = make_proof(shared.KEY, session, 'dashboard')
    listing(screens, proof)
    with pytest.raises(ActionError):
        listing(screens, proof)
    with pytest.raises(ActionError) as exc:
        invoker.invoke('walls.list', {}, shared.PLUGIN, approval={'approval_id': 'x'},
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))
    assert exc.value.code is ErrorCode.INVALID_PARAMS


def test_non_ui_role_refused(system):
    with pytest.raises(ActionError, match='UI-role') as exc:
        listing(system)
    assert exc.value.code is ErrorCode.FORBIDDEN


def test_successful_listing_is_not_audited_but_a_refusal_is(screens, paths):
    before = paths.audit_log.read_text()
    listing(screens)
    assert 'walls.list' not in paths.audit_log.read_text()[len(before):]
    with pytest.raises(ActionError):
        listing(screens, proof='not-a-proof')
    assert 'walls.list' in paths.audit_log.read_text()[len(before):]
