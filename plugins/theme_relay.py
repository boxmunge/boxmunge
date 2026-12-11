# SPDX-License-Identifier: Apache-2.0
"""Bounded same-origin theme reads through the starter's read lane."""
import http.client
import json
import re
from urllib.parse import urlsplit

MAX_ASSET = 1024 * 1024
ASSET = re.compile(r'/api/themes/[a-z][a-z0-9-]{1,31}/(tokens\.css|fonts\.css|theme\.css|fonts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.woff2|tex/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:png|webp))')
TYPES = {'css': 'text/css', 'woff2': 'font/woff2', 'png': 'image/png', 'webp': 'image/webp'}


def theme_route(handler, connection_factory, upstream_error):
    parsed = urlsplit(handler.path)
    if parsed.path != '/api/themes' and not parsed.path.startswith('/api/themes/'):
        return False
    if parsed.path == '/api/themes':
        if parsed.query:
            raise ValueError('Themes takes no query fields.')
        handler._relay('GET', '/v1/themes', lane='read')
        return True
    match = ASSET.fullmatch(parsed.path)
    if not match or parsed.query and not re.fullmatch(r'sha256=[0-9a-f]{64}', parsed.query):
        handler._json(404, {'ok': False, 'error': {'message': 'Unknown theme asset path.'}})
        return True
    target = '/v1' + handler.path.removeprefix('/api')
    expected = TYPES[match[1].rsplit('.', 1)[1]]
    with handler.server.budget.lane('read'):
        connection = connection_factory(handler.server.api_socket)
        try:
            connection.request('GET', target)
            response = connection.getresponse()
            raw = response.read(MAX_ASSET + 1)
            if len(raw) > MAX_ASSET:
                raise upstream_error('Theme asset exceeds 1 MiB. Run sudo boxmunge-server ui theme list.')
            if response.status != 200:
                if response.getheader('Content-Type', '').split(';')[0] != 'application/json':
                    raise ValueError('Expected a JSON theme error')
                document = json.loads(raw)
                if not isinstance(document, dict) or document.get('ok') is not False:
                    raise ValueError('Expected a theme error envelope')
                handler._json(response.status, document)
            else:
                if response.getheader('Content-Type') != expected:
                    raise upstream_error('Theme asset has an unexpected content type.')
                handler._send(200, raw, expected)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise upstream_error('Cannot read the selected theme from apid. Run sudo boxmunge-server ui theme list.') from exc
        finally:
            connection.close()
    return True
