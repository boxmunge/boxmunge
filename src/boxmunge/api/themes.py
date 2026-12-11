# SPDX-License-Identifier: Apache-2.0
"""Cosmetic reads shared by the plugin and gate sockets."""
import base64
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from boxmunge import theme_store
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.theme_values import SOURCE


@dataclass(frozen=True)
class AssetResponse:
    body: bytes
    headers: dict


def listing(paths):
    builtins = [{'id': identity, 'name': identity.capitalize(), 'version': '1',
                 'licence': 'Apache-2.0', 'builtin': True} for identity in SOURCE['themes']]
    installed = []
    for record in theme_store.listing(paths):
        installed.append({**{key: record.get(key, '') for key in ('id', 'name', 'version', 'licence')},
                          'builtin': False, **({'error': record['error']} if 'error' in record else {})})
    return {'themes': builtins + installed}


def asset(paths, params):
    try:
        data, content_type, sha = theme_store.read_asset(paths, params['id'], params['asset'])
    except (OSError, ValueError) as exc:
        raise ActionError(ErrorCode.NOT_FOUND, f'Theme asset unavailable: {exc}') from exc
    return {'content': base64.b64encode(data).decode('ascii'), 'content_type': content_type, 'sha256': sha}


def response(data, path):
    sha = data['sha256']
    # IDs may be replaced. Only URLs pinned to the returned digest are immutable.
    target = urlsplit(path)
    immutable = target.query == 'sha256=' + sha
    if target.query and not immutable:
        raise ActionError(ErrorCode.NOT_FOUND, 'Theme asset digest does not match this installed revision.')
    return AssetResponse(base64.b64decode(data['content']), {
        'Content-Type': data['content_type'], 'ETag': '"' + sha + '"',
        'Content-Location': target.path + '?sha256=' + sha,
        'Cache-Control': 'public, max-age=31536000, immutable' if immutable else 'no-cache',
        'X-Content-Type-Options': 'nosniff'})


def route(app, method, target, *, gate=False):
    from boxmunge.api.server import ok_body
    parsed = urlsplit(target)
    if method != 'GET' or not (parsed.path == '/v1/themes' or parsed.path.startswith('/v1/themes/')):
        return None
    name, params = 'themes.list', {}
    if parsed.path != '/v1/themes':
        parts = parsed.path.split('/')
        name, params = 'themes.asset', {'id': parts[3], 'asset': '/'.join(parts[4:])}
    # The gate socket already fixes the peer identity and deliberately has no action invocations.
    if gate:
        if (name == 'themes.asset' and params['asset'] not in {'tokens.css', 'fonts.css'}
                and not re.fullmatch(r'fonts/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.woff2', params['asset'])):
            raise ActionError(ErrorCode.NOT_FOUND, 'The gate may read only compiled tokens and fonts.')
        data = listing(app._invoker.paths) if name == 'themes.list' else asset(app._invoker.paths, params)
    else:
        data = app._invoker.invoke(name, params, app._principal).data
    return 200, response(data, target) if name == 'themes.asset' else ok_body(data, action=name)
