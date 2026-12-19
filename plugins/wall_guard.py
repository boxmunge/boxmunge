# SPDX-License-Identifier: Apache-2.0
"""Screen requests cannot enter the dashboard's owner handlers."""
import http.client
from importlib import import_module
from pathlib import Path
import re

from gate.wall_paths import wall_path_allowed

REFUSAL = b'This status screen cannot do that.'


def screen_request(headers) -> bool:
    """Presence is enough, including an empty or repeated HTTP header."""
    return any(name.lower() == 'x-boxmunge-wall' for name in headers)


def refuse_non_screen(path, method):
    if method in ('GET', 'HEAD') and wall_path_allowed(path):
        return None
    status = 404 if method in ('GET', 'HEAD') and path.startswith('/wall/') else 403
    return status, [('Content-Type', 'text/plain; charset=utf-8')], REFUSAL


def _serving_module(name):
    try:
        return import_module('plugins.' + name)
    except ModuleNotFoundError as exc:
        if exc.name != 'plugins.' + name:
            raise
        raise RuntimeError(f'Status screen support is incomplete: plugins/{name}.py is missing.') from exc


class WallReader:
    """Read-lane relay plus local layout locations for the bound API.

    reader(method, target, params=None) returns (HTTP status, JSON envelope).
    The API selects its safe source and loads from assets/overrides locally.
    No browser-selected URL, proof or action document is accepted here.
    """

    def __init__(self, handler):
        self.handler = handler
        self.assets = handler.server.assets
        self.cache = getattr(handler.server.budget, 'wall_cache', None)
        self.overrides = getattr(handler.server, 'layout_overrides',
            Path('/data/layouts') if getattr(handler.server, 'production', False)
            else self.assets / '.local-layouts')

    def __call__(self, method, target, params=None):
        return self.handler._request_api(method, target, params, lane='wall')


class ScreenRoutes:
    """Shared installed/preview dispatch; the owner methods run only after this boundary."""

    def _screen_response(self, response):
        status, headers, body = response
        headers = dict(headers)
        content_type = headers.pop('Content-Type', 'text/plain; charset=utf-8')
        self._send(status, body, content_type, headers=headers)

    def parse_request(self):
        if not super().parse_request():
            return False
        if screen_request(self.headers):
            response = refuse_non_screen(self.path, self.command)
            if response is not None:
                self.close_connection = True
                self._screen_response(response)
                return False
        return True

    def _wall_request(self, method):
        headers = getattr(self, 'headers', {})
        screen = screen_request(headers)
        if not screen and not self.path.startswith(('/wall/', '/api/wall/')) and self.path != '/favicon.ico':
            return False
        if screen:
            response = refuse_non_screen(self.path, method)
            if response is not None:
                if method not in ('GET', 'HEAD'):
                    self.close_connection = True
                self._screen_response(response)
                return True
        if method not in ('GET', 'HEAD'):
            return False
        navigation = (self.path in ('/', '/wall/') and headers.get('Sec-Fetch-Mode') == 'navigate'
                      and headers.get('Sec-Fetch-Dest') == 'document')
        if not self._allowed(document_navigation=navigation):
            self._screen_response((403, [], REFUSAL))
            return True
        self._serve_wall()
        return True

    def _serve_wall(self):
        try:
            assets = _serving_module('wall_assets')
            theme = self._wall_theme() if self.path.startswith('/wall/theme/') else None
            response = assets.serve(self.path, self.headers, theme)
            if response is None:
                api = _serving_module('wall_api')
                path, _, query = self.path.partition('?')
                response = api.serve(path, query, self.headers, WallReader(self))
            self._screen_response(response if response is not None else (404, [], b'Unknown status screen route.'))
        except (RuntimeError, ValueError, OSError) as exc:
            self._screen_response((503, [], str(exc).encode()))
        except self.wall_errors as exc:
            self._screen_response((503, [], str(exc).encode()))

    def _wall_theme(self):
        if self.path in {f'/wall/theme/{name}.css' for name in ('graphite', 'fathom', 'sodium', 'phosphor')}:
            return None
        theme_module = _serving_module('wall_theme')
        def appearance():
            status, document = self._request_api('GET', '/v1/appearance', lane='wall')
            data = document.get('data') if status == 200 and document.get('ok') is True else None
            if (not isinstance(data, dict) or not isinstance(data.get('theme'), str)
                    or not re.fullmatch(r'[a-z][a-z0-9-]{1,31}', data['theme'])
                    or data.get('mode') not in ('dark', 'light', 'auto')):
                raise ValueError('Cannot read the active status screen theme from apid.')
            return {key: data[key] for key in ('theme', 'mode') if key in data}
        cache = getattr(self.server.budget, 'wall_cache', None)
        data = cache.get(('appearance',), appearance) if cache is not None else appearance()
        name = data.get('theme') if isinstance(data, dict) else None
        if not isinstance(name, str) or not re.fullmatch(r'[a-z][a-z0-9-]{1,31}', name):
            raise ValueError('Cannot read the active status screen theme from apid.')
        return theme_module.ThemeSource(name, self._wall_theme_bytes,
            cache=getattr(self.server.budget, 'theme_cache', None),
            compiled=getattr(self.server.budget, 'theme_compiled', None))

    def _wall_theme_bytes(self, target):
        adapter = import_module(type(self).__module__)
        from plugins.theme_relay import MAX_ASSET
        with self.server.budget.lane('wall'):
            connection = adapter.UnixConnection(self.server.api_socket)
            try:
                connection.request('GET', target)
                response = connection.getresponse()
                raw = response.read(MAX_ASSET + 1)
                if response.status != 200 or len(raw) > MAX_ASSET:
                    raise ValueError('Cannot read a bounded status screen theme asset from apid.')
                return raw, response.getheader('Content-Type', ''), response.getheader('ETag', '')
            except http.client.HTTPException as exc:
                raise ValueError('Cannot read the status screen theme from apid.') from exc
            finally:
                connection.close()

    def do_GET(self):
        if not self._wall_request('GET'):
            self._owner_GET()

    def do_HEAD(self):
        if not self._wall_request('HEAD'):
            self.send_error(501, "Unsupported method ('HEAD')")

    def do_POST(self):
        if not self._wall_request('POST'):
            self._owner_POST()

    def do_PUT(self):
        if not self._wall_request('PUT'):
            self._owner_PUT()

    def do_DELETE(self):
        if not self._wall_request('DELETE'):
            self._owner_DELETE()

    def _unsupported(self):
        if not self._wall_request(self.command):
            self.send_error(501, f"Unsupported method ({self.command!r})")

    do_PATCH = do_OPTIONS = do_TRACE = do_CONNECT = _unsupported
