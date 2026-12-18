# SPDX-License-Identifier: Apache-2.0
"""Root's status screen tools share the apid store and live passkey checks."""
from urllib.parse import urlencode

from boxmunge.api import plugin_wall
from boxmunge.api import root_state
from boxmunge.api.passkeys import PasskeyStore
from boxmunge.api.plugin_grants import PluginGrants
from boxmunge.api.wall_sessions import WallSessions, values
from boxmunge.api.webauthn import VerificationError


def call(paths, operation, value):
    walls = WallSessions.live(paths)
    if operation == 'walls.list':
        if value:
            raise ValueError('Status screen listing takes no parameters.')
        return {'walls': walls.listing()}
    if operation == 'walls.revoke':
        with walls.locked():
            walls._revoke(value, reason='root')
        return {}
    from boxmunge.api.admission import parse
    params = parse(value)
    if not isinstance(params, dict):
        raise ValueError('Send status screen parameters as an object.')
    if operation == 'walls.extend':
        if set(params) != {'id', 'days'}:
            raise ValueError('Extend a status screen with its id and days.')
        with walls.locked():
            walls._extend(params['id'], params['days'])
        return {}
    if operation != 'walls.create' or set(params) - {'plugin', 'credential', 'layout', 'project', 'label', 'days'} or not {'plugin', 'credential', 'layout', 'label'} <= set(params):
        raise ValueError('Create a status screen with plugin, credential, layout and label.')
    with walls.locked():
        return create(paths, walls, params)


def create(paths, walls, params):
    grant = PluginGrants(paths, owner=root_state.OWNER).get(params['plugin'])
    if (grant.release or {}).get('role') != 'ui':
        raise VerificationError('Status screens require a UI-role plugin.')
    values(params['layout'], params.get('project'), params['label'], params.get('days', 30))
    keys = PasskeyStore(paths).listing_for_gate()
    if not any(key['credential_id'] == params['credential'] for key in keys):
        raise VerificationError('Choose an active passkey id from ui passkeys list for this status screen.')
    plugin_wall.enable_for_create(paths, grant.name)
    record = walls._create(params['credential'], grant.host, params['layout'], params.get('project'),
                               params['label'], params.get('days', 30), plugin=grant.name)
    return {'id': record['id'], 'url': 'https://'+grant.host+'/__boxmunge/wall?'+urlencode({'code': record['code']})}
