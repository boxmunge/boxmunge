# SPDX-License-Identifier: Apache-2.0
"""Fixed status screen aliases; never directory serving or URL normalisation."""
import hashlib
from pathlib import Path
from typing import Mapping
from urllib.parse import urljoin

from gate.wall_paths import WALL_ALIASES, wall_path_allowed
from .wall_theme import ThemeSource, rewrite_css

ROOT = Path(__file__).resolve().parent / 'dashboard-starter'
CONTENT_TYPES = {'.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
                 '.css': 'text/css; charset=utf-8', '.json': 'application/json',
                 '.woff2': 'font/woff2', '.svg': 'image/svg+xml'}


def _reply(status, body, content_type, headers):
    etag = '"' + hashlib.sha256(body).hexdigest() + '"'
    output = [('Content-Type', content_type), ('Cache-Control', 'no-cache'),
              ('ETag', etag), ('X-Content-Type-Options', 'nosniff')]
    supplied = next((value for key, value in headers.items() if key.lower() == 'if-none-match'), '')
    candidates = [value.strip().removeprefix('W/') for value in supplied.split(',')]
    if status == 200 and (etag in candidates or '*' in candidates):
        return 304, output, b''
    return status, output, body


def _fonts():
    aliases = {file: path for path, file in WALL_ALIASES.items() if file.startswith('fonts/')}
    return rewrite_css((ROOT / 'fonts.css').read_text(), lambda target: 'url("' + aliases[target] + '")').encode()


def _style():
    def permitted(target):
        path = urljoin('/wall/style.css', target)
        return 'url("' + path + '")' if path in WALL_ALIASES else 'none'
    # Reuse the shared components while removing icon URLs outside the table.
    return ('\n'.join(rewrite_css((ROOT / file).read_text(), permitted)
                      for file in ('style.css', 'starter.css')) + '\n' + (ROOT / 'wall.css').read_text()).encode()


def serve(path: str, headers: Mapping[str, str], theme: ThemeSource | None) -> tuple[int, list[tuple[str, str]], bytes] | None:
    """GET/HEAD assets; callers enforce methods before dispatch and omit HEAD bodies.

    API and gate routes belong to their respective dispatchers. All unknown or
    noncanonical wall asset paths are explicit 404s, including query strings.
    """
    if path == '/':
        return 303, [('Location', '/wall/'), ('Cache-Control', 'no-cache')], b''
    if not (path.lower().startswith('/wall') or path.lower().startswith('/favicon.ico')):
        return None
    if not wall_path_allowed(path):
        return _reply(404, b'Unknown status screen asset.', 'text/plain', headers)
    try:
        if path in WALL_ALIASES:
            file = WALL_ALIASES[path]
            raw = _style() if file == 'wall.css' else (ROOT / file).read_bytes()
            kind = CONTENT_TYPES[Path(file).suffix]
        elif path == '/wall/wall-fonts.css':
            raw, kind = _fonts(), CONTENT_TYPES['.css']
        elif path.startswith('/wall/theme/') and theme is not None:
            raw, kind = theme.asset(path)
        else:
            raise KeyError(path)
        return _reply(200, raw, kind, headers)
    except KeyError:
        return _reply(404, b'Unknown status screen asset.', 'text/plain', headers)
    except (OSError, ValueError, UnicodeError):
        return _reply(503, b'Cannot load this status screen asset. Inspect the selected theme and dashboard files.', 'text/plain', headers)
