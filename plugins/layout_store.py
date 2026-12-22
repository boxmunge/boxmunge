# SPDX-License-Identifier: Apache-2.0
"""Revision-checked layout overrides and their plugin-local browser routes."""
import copy
from functools import cache
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
import threading
from urllib.parse import urlsplit

if __package__:
    from plugins import wall_views
    from plugins.dashboard_layouts import IDENTIFIER, load_layouts, validate_layout
    from plugins.routes import parse
else:
    import wall_views
    from dashboard_layouts import IDENTIFIER, load_layouts, validate_layout
    from routes import parse

LOG = logging.getLogger(__name__)
MAX_FILE = 256 * 1024
MAX_FILES = 64
MAX_BODY = MAX_FILE + 8192
_LOCK = threading.RLock()
GONE_MESSAGE = 'This view changed or was removed meanwhile. Reload and try again.'
SCOPE = '@scope'
PROJECT_NAME = re.compile(r'[a-z0-9][a-z0-9-]{0,62}')
NO_TEMPLATE_SAVE = ('Templates are read-only. Make a view from the template, choosing its project, '
                    'then edit the view: a view never has a scope or "@scope".')


def kind_of(record):
    """A template is a shipped layout (until a view of the same id shadows it) or any layout with a project scope;
    a view is every stored, unscoped layout."""
    document = record['document']
    if document is not None and document.get('scope') == 'project':
        return 'template'
    return 'view' if record['override'] else 'template'


UNCHECKED = 'This panel could not be checked for status screens.'


def screen_verdicts(document):
    """Per panel id: whether a status screen shows it, from the enforcing code (wall_views).
    One bad panel is reported as not shown and logged; it never fails the list."""
    verdicts = {}
    for panel in document['panels']:
        try:
            reason = wall_views.screen_verdict(panel)
        except Exception:
            LOG.exception('Screen verdict failed for panel %r', panel.get('id'))
            reason = UNCHECKED
        verdicts[panel['id']] = {'shown': True} if reason is None else {'shown': False, 'reason': reason}
    return verdicts


def _walk(value):
    """(container, key) of every value equal to @scope, at any depth."""
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, child in list(items):
        if child == SCOPE:
            yield value, key
        else:
            yield from _walk(child)


def _scoped_refs(layout):
    """(container, key) for each source, action or params value naming the @scope project."""
    for panel in layout['panels']:
        for field in ('source', 'action', 'params'):
            yield from _walk(panel.get(field))


def require_view(layout):
    """A view never has `scope` or `@scope`: each panel names its own project or the box."""
    if 'scope' in layout or next(_scoped_refs(layout), None) is not None:
        raise ValueError(NO_TEMPLATE_SAVE)
    return layout


def bind_project(layout, project):
    """A view's copy of a template: @scope becomes *project*, and the scope field goes."""
    if not isinstance(project, str) or not PROJECT_NAME.fullmatch(project):
        raise StoreError(400, 'Choose the project by its name: lowercase letters, digits and hyphens.')
    for owner, key in list(_scoped_refs(layout)):
        owner[key] = project
    layout.pop('scope', None)


@cache
def owned_fields():
    """Use the shipped schema as the editor's field ownership contract."""
    path = Path(__file__).parent / 'dashboard-starter/layout.schema.json'
    try:
        schema = json.loads(path.read_text(encoding='utf-8'))
        root = schema['properties']
        panels = root['panels']['items']['properties']
        if not isinstance(root, dict) or not root or not isinstance(panels, dict) or not panels:
            raise ValueError('Root and panel properties must be non-empty objects.')
        return (tuple(field for field in root if field not in {'format', 'id', 'scope', 'ext', 'panels'}),
                tuple(field for field in panels if field not in {'id', 'ext'}))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise StoreError(500, f'Cannot load editor ownership from layout schema {path}: {exc}') from exc


class StoreError(Exception):
    """An HTTP status and a JSON-envelope error for the layout editor."""
    def __init__(self, status, message, **details):
        super().__init__(message)
        self.status = status
        self.error = {'message': message, **details}


def _invalid(exc):
    reason = ('The saved view file is damaged. Download it, then Delete a local view or Revert to restore the shipped layout.'
              if isinstance(exc, (json.JSONDecodeError, UnicodeError, RecursionError)) else str(exc))
    return StoreError(422, 'This view cannot be saved. Fix the listed problems and try again.', reasons=[reason])


def _identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise StoreError(400, 'Choose a layout name using a lowercase letter, then lowercase letters, digits, underscores or hyphens; at most 63 characters.')
    return value


def _revision(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest() if raw is not None else None


def _base_revision(value):
    if value is not None and (not isinstance(value, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', value)):
        raise StoreError(400, 'Send a sha256 revision or null for a new layout.')


def _raw(path, identifier):
    """Read bounded, single-link files without following directory or file links."""
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        try:
            fd = os.open(identifier + '.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_FILE:
                raise StoreError(413, 'Layout must be a plain file, with one link, at most 256 KiB.')
            raw = stream.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE:
            raise StoreError(413, 'Layout exceeds 256 KiB.')
        return raw
    finally:
        os.close(directory)


def merge_owned(stored, edited):
    """Keep stored metadata and surviving panel order; append newly added panels."""
    if not isinstance(stored, dict) or not isinstance(edited, dict) or not isinstance(edited.get('panels'), list):
        raise ValueError('Send a layout object with a panels array.')
    root_owned, panel_owned = owned_fields()
    result = copy.deepcopy(stored)
    for field in root_owned:
        if field in edited:
            result[field] = copy.deepcopy(edited[field])
        else:
            result.pop(field, None)
    changed = {}
    for panel in edited['panels']:
        if not isinstance(panel, dict) or not isinstance(panel.get('id'), str) or panel['id'] in changed:
            raise ValueError('Panel ids must be present and unique within a layout.')
        changed[panel['id']] = panel
    panels = []
    for panel in stored['panels']:
        if panel['id'] in changed:
            panels.append((copy.deepcopy(panel), changed.pop(panel['id'])))
    panels.extend(({'id': identifier}, panel) for identifier, panel in changed.items())
    result['panels'] = []
    for panel, edit in panels:
        for field in panel_owned:
            if field in edit:
                panel[field] = copy.deepcopy(edit[field])
            else:
                panel.pop(field, None)
        result['panels'].append(panel)
    return result


class LayoutStore:
    """One override directory; all instances share the process's mutation lock."""
    def __init__(self, assets, overrides):
        self.assets, self.overrides = Path(assets), Path(overrides)
        self.repo = self.assets / 'layouts'

    def _current(self, identifier):
        raw = _raw(self.overrides, identifier)
        return raw if raw is not None else _raw(self.repo, identifier)

    def _check(self, identifier, base_revision):
        _base_revision(base_revision)
        raw = self._current(identifier)
        current = _revision(raw)
        if current != base_revision:
            raise StoreError(409, 'Layout changed; reload before saving or reverting.', revision=current)
        return raw

    def list(self):
        with _LOCK:
            result = load_layouts(self.assets, self.overrides)
            for item in result['layouts']:
                identifier = item['id']
                # Invalid filenames remain visible through the loader's error record.
                item.update(status='override' if item['override'] else 'repo', differs=False, revision=None,
                            kind=kind_of(item))
                if item['document'] is not None:
                    try:
                        item['screen'] = screen_verdicts(item['document'])
                    except Exception:
                        LOG.exception('Screen verdicts failed for layout %r', identifier)
                        item['screen'] = {}
                try:
                    _identifier(identifier)
                    shipped = _raw(self.repo, identifier)
                    if item['override']:
                        if shipped is None:
                            item['status'] = 'local-only'
                        raw = _raw(self.overrides, identifier)
                        item['differs'] = shipped is not None and raw != shipped
                    else:
                        raw = shipped
                    item['revision'] = _revision(raw)
                except (OSError, StoreError):
                    item['document'] = None
                    item['error'] = item['error'] or 'This layout file cannot be read safely. Download is unavailable. Use Delete for a local layout or Revert to restore the shipped layout.'
                if item['error']:
                    safe = item['revision'] is not None
                    reason = ('This layout file is damaged. Download it to keep a copy, then '
                              if safe else item['error'].split(' Download', 1)[0] + ' Download is unavailable. ')
                    if item['status'] == 'local-only':
                        remedy = 'Delete it to start again.'
                    elif item['override']:
                        remedy = 'Revert to restore the shipped layout.'
                    else:
                        remedy = 'Ask the box owner to restore the shipped layout file.'
                    item['error'] = reason + remedy
            return result

    def _encode(self, identifier, layout):
        try:
            validate_layout(layout)
            require_view(layout)
            if layout['id'] != identifier:
                raise ValueError('Layout id must match its filename.')
            raw = (json.dumps(layout, ensure_ascii=False, allow_nan=False, separators=(',', ':')) + '\n').encode('utf-8')
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
            raise _invalid(exc) from exc
        if len(raw) > MAX_FILE:
            raise StoreError(413, 'Layout exceeds 256 KiB.')
        return raw

    def _write(self, identifier, raw):
        self.overrides.mkdir(parents=True, exist_ok=True)
        directory = os.open(self.overrides, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        temporary = '.layout-' + secrets.token_hex(16)
        try:
            names = [name for name in os.listdir(directory) if name.endswith('.json')]
            if identifier + '.json' not in names and len(names) >= MAX_FILES:
                raise StoreError(413, 'At most 64 views are allowed; delete or reset one before adding another.')
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            try:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, identifier + '.json', src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)
            finally:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except FileNotFoundError:
                    pass
        finally:
            os.close(directory)

    def save(self, identifier, layout, base_revision, *, merge=False):
        _identifier(identifier)
        with _LOCK:
            current = self._check(identifier, base_revision)
            if merge:
                try:
                    if not isinstance(layout, dict) or layout.get('id') != identifier:
                        raise ValueError('Layout id must match its filename.')
                    if current is None:
                        raise ValueError('Cannot merge a missing layout; save a complete layout first.')
                    layout = merge_owned(validate_layout(parse(current), allow_overlap=True), layout)
                except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
                    raise _invalid(exc) from exc
            raw = self._encode(identifier, layout)
            self._write(identifier, raw)
            return {'revision': _revision(raw)}

    def duplicate(self, identifier, new_id, title, project=None):
        """A new view from any layout. A template's @scope becomes *project* (required for a scoped template)."""
        _identifier(identifier)
        _identifier(new_id)
        with _LOCK:
            if self._current(new_id) is not None:
                raise StoreError(409, 'That layout name already exists. Choose another name.', revision=_revision(self._current(new_id)))
            raw = self._current(identifier)
            if raw is None:
                raise StoreError(404, 'Layout not found.')
            try:
                layout = validate_layout(parse(raw))
                if layout['id'] != identifier:
                    raise ValueError('Layout id must match its filename.')
            except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
                raise _invalid(exc) from exc
            layout.update(id=new_id, title=title)
            if project is not None or layout.get('scope') == 'project':
                if project is None:
                    raise StoreError(400, 'This template needs a project: choose the project for the new view.')
                if layout.get('scope') != 'project':
                    raise StoreError(400, 'Only a project template takes a project.')
                bind_project(layout, project)
            raw = self._encode(new_id, layout)
            self._write(new_id, raw)
            return {'id': new_id, 'revision': _revision(raw)}

    def download(self, identifier):
        _identifier(identifier)
        with _LOCK:
            raw = self._current(identifier)
            if raw is None:
                raise StoreError(404, 'Layout not found.')
            return raw

    def revert(self, identifier, base_revision):
        _identifier(identifier)
        _base_revision(base_revision)
        with _LOCK:
            try:
                directory = os.open(self.overrides, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except FileNotFoundError:
                current = self._check(identifier, base_revision)
                if current is None:
                    raise StoreError(404, 'Layout not found.')
                raise StoreError(409, 'Already the shipped layout; nothing to revert.', code='already_shipped', revision=_revision(current))
            try:
                try:
                    info = os.stat(identifier + '.json', dir_fd=directory, follow_symlinks=False)
                except FileNotFoundError:
                    info = None
                if info is not None and stat.S_ISDIR(info.st_mode):
                    raise StoreError(400, 'Cannot revert a directory; remove the layout directory manually.')
                if info is None or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_FILE):
                    current = self._check(identifier, base_revision)
                    if current is None:
                        raise StoreError(404, 'Layout not found.')
                    if info is None:
                        raise StoreError(409, 'Already the shipped layout; nothing to revert.', code='already_shipped', revision=_revision(current))
                # Rejected file states are unlinked without opening or reading them.
                shipped = _raw(self.repo, identifier)
                try:
                    os.unlink(identifier + '.json', dir_fd=directory)
                except FileNotFoundError:
                    return {'revision': _revision(shipped)}
                except IsADirectoryError:
                    raise StoreError(400, 'Cannot revert a directory; remove the layout directory manually.') from None
                os.fsync(directory)
            finally:
                os.close(directory)
            return {'revision': _revision(shipped)}


def _body(handler):
    lengths = handler.headers.get_all('Content-Length')
    if (handler.headers.get('Transfer-Encoding') is not None or not lengths or len(lengths) != 1
            or not re.fullmatch(r'[0-9]{1,6}', lengths[0]) or int(lengths[0]) > MAX_BODY
            or handler.headers.get_all('Content-Type') != ['application/json']):
        handler.close_connection = True
        raise ValueError('Send one bounded JSON body with Content-Length.')
    raw = handler.rfile.read(int(lengths[0]))
    if len(raw) != int(lengths[0]):
        raise ValueError('Request body is incomplete.')
    body = parse(raw)
    if not isinstance(body, dict):
        raise ValueError('Send a JSON object.')
    return body


def _fields(body, required, optional=()):
    if not set(required) <= body.keys() or body.keys() - set(required) - set(optional):
        raise ValueError('Send only ' + ', '.join(required) + (' and optional ' + ', '.join(optional) if optional else '') + '.')


def layout_route(handler, method):
    """Dispatch the fixed layout API locally; capacity errors reach the handler."""
    parsed = urlsplit(handler.path)
    if parsed.path != '/api/layouts' and not parsed.path.startswith('/api/layouts/'):
        return False
    keep_closed = getattr(handler, 'close_connection', False)
    if method != 'GET':
        # Every exit before a complete body closes without draining the request.
        handler.close_connection = True
    try:
        if method != 'GET' and (not handler._allowed() or handler.headers.get_all('Origin') != [handler.server.origin]):
            raise StoreError(403, 'Open this dashboard directly; cross-origin actions are refused.')
        if parsed.query:
            raise ValueError('Layouts take no query fields.')
        match = re.fullmatch(r'/api/layouts/([a-z][a-z0-9_-]{0,62})(?:/(duplicate|download))?', parsed.path)
        if parsed.path == '/api/layouts' and method == 'GET':
            identifier, operation = None, 'list'
        elif match:
            identifier, operation = match.groups()
        else:
            raise StoreError(404, 'Unknown layout route.')
        if method not in ({'GET'} if operation in ('list', 'download') else {'POST'} if operation == 'duplicate' else {'PUT', 'DELETE'}):
            raise StoreError(405, 'Method is not allowed for this layout route.')
        body = _body(handler) if method != 'GET' else None
        if method != 'GET':
            handler.close_connection = keep_closed
        if method == 'PUT':
            _fields(body, ('layout', 'base_revision'), ('merge',))
            if 'merge' in body and type(body['merge']) is not bool:
                raise ValueError('merge must be a boolean.')
            _base_revision(body['base_revision'])
        elif method == 'DELETE':
            _fields(body, ('base_revision',))
            _base_revision(body['base_revision'])
        elif method == 'POST':
            _fields(body, ('new_id', 'title'), ('project',))
            _identifier(body['new_id'])
        overrides = getattr(handler.server, 'layout_overrides', Path('/data/layouts') if getattr(handler.server, 'production', False) else handler.server.assets / '.local-layouts')
        store = LayoutStore(handler.server.assets, overrides)
        with handler.server.budget.lane('read' if method == 'GET' else 'control'):
            if operation == 'download':
                handler._send(200, store.download(identifier), 'application/json',
                              headers={'Content-Disposition': f'attachment; filename="{identifier}.json"'})
                return True
            if operation == 'list':
                result = store.list()
            elif method == 'PUT':
                result = store.save(identifier, body['layout'], body['base_revision'], merge=body.get('merge', False))
            elif method == 'DELETE':
                result = store.revert(identifier, body['base_revision'])
            else:
                result = store.duplicate(identifier, body['new_id'], body['title'], body.get('project'))
            handler._json(200, {'ok': True, 'data': result})
    except StoreError as exc:
        handler._json(exc.status, {'ok': False, 'error': exc.error})
    except FileNotFoundError:
        # A concurrent save, revert or duplicate removed a file or directory under this one.
        handler._json(409, {'ok': False, 'error': {'message': GONE_MESSAGE}})
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
        handler._json(400, {'ok': False, 'error': {'message': str(exc)}})
    return True
