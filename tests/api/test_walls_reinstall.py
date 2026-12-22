# SPDX-License-Identifier: Apache-2.0
"""A same-host plugin reinstall pauses status screens; it never unpairs them."""
from email.message import Message

import pytest
import yaml

from boxmunge.api import plugin_wall
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.ui_api import GateApiApp
from boxmunge.api.webauthn import VerificationError
from tests.api import test_walls as feature
from tests.api import test_walls_amendment as amendment
from tests.api.unix_http import serving

screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system
HOST = 'ui.example.com'
GATE_KEY = b'g'*32
TOKEN = 'a'*64


def set_phase(paths, doc, phase):
    doc['plugins']['dashboard']['phase'] = phase
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))


def forward_headers(cookie):
    values = Message()
    for key, value in [('Host', HOST), ('X-Gate-Proxy', TOKEN), ('Cookie', cookie),
                       ('X-Forwarded-Uri', '/wall/'), ('X-Forwarded-Method', 'GET')]:
        values[key] = value
    return values


@pytest.fixture
def wired(screens, sock_path, monkeypatch):
    """A paired screen checked through the real gate, apid wire and store."""
    import gate.app
    monkeypatch.setattr(gate.app, 'SCREEN_CHECK_TTL', 0)  # these tests follow apid's answer per request
    from gate.app import Gate
    from gate.client import Apid
    from gate.security import wall_cookie
    service, _, code = amendment.paired(screens)
    secret = service.call('wall.exchange', {'host': HOST, 'code': code, 'address': '203.0.113.9'})['session']
    cookie = wall_cookie(GATE_KEY, HOST, secret).split(';', 1)[0]
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {HOST: 'dashboard'}}, Apid(str(sock_path)), GATE_KEY, TOKEN)
    with serving(GateApiApp(screens[0].paths, service), sock_path):
        yield lambda: gate.handle('GET', '/forward-auth', forward_headers(cookie), b''), secret


def test_same_host_reinstall_keeps_screen_paired(screens, paths, wired):
    check, secret = wired
    doc = screens[-1]
    assert check()[0] == 200
    set_phase(paths, doc, 'installing')
    status, response, _ = check()
    assert status == 503 and 'Set-Cookie' not in response
    set_phase(paths, doc, 'active')
    assert check()[0] == 200
    assert feature.store(paths).check(secret, HOST, '203.0.113.9')['plugin'] == 'dashboard'


@pytest.mark.parametrize('phase', ['installing', 'failed'])
def test_transient_phase_is_unavailable_not_ended(screens, paths, wired, phase):
    check, secret = wired
    set_phase(paths, screens[-1], phase)
    status, response, _ = check()
    assert status == 503 and 'Set-Cookie' not in response
    with pytest.raises(ActionError) as caught:
        feature.store(paths).check(secret, HOST, '203.0.113.9')
    assert caught.value.code is ErrorCode.UNAVAILABLE
    assert len(feature.store(paths).listing()) == 1


@pytest.mark.parametrize('phase', ['installing', 'failed'])
def test_pairing_link_waits_out_reinstall(screens, paths, phase):
    service, _, code = amendment.paired(screens)
    set_phase(paths, screens[-1], phase)
    with pytest.raises(ActionError) as caught:
        service.call('wall.exchange', {'host': HOST, 'code': code, 'address': '203.0.113.9'})
    assert caught.value.code is ErrorCode.UNAVAILABLE
    set_phase(paths, screens[-1], 'active')
    assert service.call('wall.exchange', {'host': HOST, 'code': code, 'address': '203.0.113.9'})['session']


@pytest.mark.parametrize('change', ['removed', 'host', 'denied', 'role', 'removing'])
@pytest.mark.parametrize('phase', ['installing', 'active'])
def test_terminal_changes_still_clear_cookie(screens, paths, wired, change, phase):
    check, secret = wired
    doc = screens[-1]
    entry = doc['plugins']['dashboard']
    entry['phase'] = 'removing' if change == 'removing' else phase
    if change == 'removed':
        del doc['plugins']['dashboard']
    elif change == 'host':
        entry['host'] = 'new.example.com'
    elif change == 'role':
        entry['release'] = {'role': 'app'}
    elif change == 'denied':
        plugin_wall.path(paths, 'dashboard').write_text('{"state":"denied"}')
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    status, response, _ = check()
    assert status == 401 and 'Max-Age=0' in response['Set-Cookie']
    with pytest.raises(VerificationError):
        feature.store(paths).check(secret, HOST, '203.0.113.9')
