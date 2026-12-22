# SPDX-License-Identifier: Apache-2.0
"""Wire checks for owner-proof isolation; requires Unix socket binding."""
import json
from urllib.parse import parse_qs, urlsplit

from boxmunge.api.server import ApiApp
from boxmunge.api.sessions import make_proof
from tests.api import test_walls as shared
from tests.api import test_plugin_authorization as auth_tests
from tests.api.unix_http import serving, call

system = auth_tests.system
screens = shared.screens
screen_keys = shared.screen_keys


def test_status_screen_secret_cannot_authorize_owner_api(screens, paths, sock_path):
    invoker, auth, _, _, _ = screens
    created = shared.create(screens)
    code = parse_qs(urlsplit(created['url']).query)['code'][0]
    secret = shared.store(paths).exchange(code, 'ui.example.com', '203.0.113.9')
    proof = make_proof(auth_tests.KEY, secret, 'dashboard')
    app = ApiApp(invoker, auth_tests.PLUGIN, mode='installed')
    with serving(app, sock_path):
        for target, body in (
            ('/v1/session', {'session_proof': proof}),
            ('/v1/approvals', {'action': 'walls.create', 'params': shared.PARAMS, 'session_proof': proof}),
            ('/v1/actions/project.health', {'params': {'project': 'myapp'}, 'session_proof': proof}),
        ):
            status, response = call(sock_path, 'POST', target, json.dumps(body).encode())
            assert status != 200 and not response['ok']
    assert not auth.ceremonies.states(auth_tests.PLUGIN)
