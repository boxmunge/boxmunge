# SPDX-License-Identifier: Apache-2.0
"""Two parameter-free status screen reads, bound by the gate's trusted headers."""
from collections.abc import Callable, Mapping
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.parse import urlencode

if __package__:
    from plugins import wall_views
    from plugins.layout_store import LayoutStore
else:
    import wall_views
    from layout_store import LayoutStore

_BINDING = re.compile(r'([a-z][a-z0-9_-]{0,62})(?:@([a-z0-9][a-z0-9-]{0,62}))?')
_PANEL = re.compile(r'/api/wall/panel/([a-z][a-z0-9_-]{0,62})')
_EXPIRY = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z')
_PROJECT = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
_NAME = re.compile(r'[a-z][a-z0-9_]{0,62}')
_UNAVAILABLE = 'Cannot update this status screen. Ask the owner to check the dashboard.'
_NOT_ON_SCREEN = 'This panel is not available on this screen.'


class Refused(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def _response(status, data=None, *, message=''):
    value = {'ok': True, 'data': data} if status == 200 else {
        'ok': False, 'error': {'code': 'unavailable' if status == 503 else 'screen_refused', 'message': message}}
    return status, [('Content-Type', 'application/json; charset=utf-8'), ('Cache-Control', 'no-store')], (
        json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8'))


def _header(headers, name, status):
    values = [value for key, value in headers.items() if key.lower() == name.lower()]
    if len(values) != 1 or not isinstance(values[0], str):
        raise Refused(status, 'This status screen did not receive a valid binding or expiry from the gate.')
    return values[0]


def _binding(headers):
    value = _header(headers, 'X-Boxmunge-Wall', 403)
    match = _BINDING.fullmatch(value)
    if match is None:
        raise Refused(403, 'This status screen needs a valid layout binding from the gate.')
    expiry = _header(headers, 'X-Boxmunge-Wall-Expires', 503)
    if not _EXPIRY.fullmatch(expiry):
        raise Refused(503, 'This status screen did not receive a valid expiry date from the gate.')
    datetime.fromisoformat(expiry.replace('Z', '+00:00'))
    return *match.groups(), expiry


def _read(reader, method, target, params=None, *, panel=False):
    try:
        status, envelope = reader(method, target, params)
    except Exception as exc:
        # Transport exceptions can include local socket paths or API details.
        raise Refused(503, _UNAVAILABLE) from exc
    if panel and status in (403, 404):
        # A panel naming a project the plugin grant cannot read: a fixed message, never apid's own words.
        raise Refused(403, _NOT_ON_SCREEN)
    if (status != 200 or not isinstance(envelope, dict) or envelope.get('ok') is not True
            or not isinstance(envelope.get('data'), dict)):
        raise Refused(503, _UNAVAILABLE)
    return envelope['data']


def _layout(reader, identity, project):
    assets = getattr(reader, 'assets', Path(__file__).parent / 'dashboard-starter')
    overrides = getattr(reader, 'overrides', Path('/data/layouts'))
    records = LayoutStore(assets, overrides).list()['layouts']
    record = next((item for item in records if item['id'] == identity), None)
    if record is None:
        return {'id': identity, 'revision': None, 'document': None, 'error': (
            f"Layout '{identity}' was removed from this dashboard. Choose a layout from the dashboard.")}, 404
    if record.get('error') or record.get('document') is None:
        return {'id': identity, 'revision': record.get('revision'), 'document': None, 'error': (
            'This status screen layout cannot be read. Repair or replace it from the dashboard.')}, 422
    if record['document'].get('scope') == 'project' and project is None:
        raise Refused(403, 'This status screen needs a bound project.')
    return record, 200


SCREEN_PANEL_TYPES = frozenset({*wall_views.SAFE_PANEL_TYPES, 'action'})


def _display(record):
    if record['document'] is None:
        return record
    document = record['document']
    visible = {key: document[key] for key in ('format', 'id', 'title', 'scope', 'grid') if key in document}
    visible['panels'] = []
    for panel in document['panels']:
        if panel['type'] not in SCREEN_PANEL_TYPES:
            continue  # owner-only panel types are not part of a status screen
        value = {key: panel[key] for key in ('id', 'type', 'title', 'at')}
        if panel['type'] == 'action':
            value['risk'] = 'Approval required'
        else:
            for key in ('show', 'format', 'kind', 'y'):
                if key in panel:
                    value[key] = panel[key]
        visible['panels'].append(value)
    return {'id': record['id'], 'revision': record['revision'], 'document': visible, 'error': None}


def _appearance(reader):
    def projected():
        value = wall_views.project('appearance.get', _read(reader, 'GET', '/v1/appearance'))
        if (not isinstance(value.get('theme'), str) or not re.fullmatch(r'[a-z][a-z0-9-]{1,31}', value['theme'])
                or value.get('mode') not in ('dark', 'light', 'auto')):
            raise Refused(503, _UNAVAILABLE)
        return value
    cache = getattr(reader, 'cache', None)
    return cache.get(('appearance', 'layout'), projected) if cache is not None else projected()


def _panel_data(reader, name, params):
    # Only named app data uses the editor's app GET path. The other safe
    # observe operations use the editor's POST /v1/actions/<read> path.
    if name == 'app.data':
        project, endpoint = params.get('project'), params.get('name')
        arguments = params.get('arguments', '{}')
        if (not isinstance(project, str) or not _PROJECT.fullmatch(project)
                or not isinstance(endpoint, str) or not _NAME.fullmatch(endpoint)
                or not isinstance(arguments, str) or len(arguments.encode('utf-8')) > 16384):
            raise Refused(403, 'This status screen has an invalid app data binding.')
        json.loads(arguments)
        return _read(reader, 'GET', f'/v1/apps/{project}/data/{endpoint}?' + urlencode({'arguments': arguments}), panel=True)
    return _read(reader, 'POST', '/v1/actions/' + name, params, panel=True)


def serve(path: str, query: str, headers: Mapping[str, str], reader: Callable) -> tuple[int, list[tuple[str, str]], bytes] | None:
    """reader(method, target, params=None) returns (status, apid JSON envelope).

    Optional reader.assets/overrides select the installed or preview layout
    directories. Layouts and their revisions are read afresh on every poll.
    """
    if path != '/api/wall/layout' and not path.startswith('/api/wall/'):
        return None
    if query:
        return _response(400, message='Status screen reads take no query parameters.')
    match = _PANEL.fullmatch(path)
    if path != '/api/wall/layout' and match is None:
        return _response(404, message='This status screen panel was not found.')
    try:
        identity, project, expiry = _binding(headers)
        record, status = _layout(reader, identity, project)
        if path == '/api/wall/layout':
            return _response(200, {'layout': _display(record), 'appearance': _appearance(reader), 'expires': expiry})
        if status != 200:
            raise Refused(status, record['error'])
        try:
            name, params, show = wall_views.panel(record['document'], match[1], project)
        except KeyError:
            raise Refused(404, 'This panel is not part of this status screen layout.') from None
        except ValueError as exc:
            raise Refused(403, str(exc)) from None
        cache = getattr(reader, 'cache', None)
        def projected():
            return wall_views.project(name, _panel_data(reader, name, params), show=show)
        key = (identity, project, match[1], record['revision'])
        data = cache.get(key, projected) if cache is not None else projected()
        return _response(200, data)
    except Refused as exc:
        return _response(exc.status, message=exc.message)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return _response(503, message=_UNAVAILABLE)
