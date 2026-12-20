# SPDX-License-Identifier: Apache-2.0
"""Shared status screen routes and shipped aliases; the starter imports this contract."""
import re

WALL_LEAVE_PATH = '/__boxmunge/wall/leave'
# Paths are starter-relative shipped files, or explicit generated handlers (@).
# wall.html, wall.js and wall.css are supplied by the status screen serving step.
WALL_FILE_TABLE = {
    '/': '@redirect',
    '/wall/': 'wall.html',
    '/favicon.ico': 'icons/box.svg',
    '/wall/main.js': 'wall.js',
    '/wall/style.css': 'wall.css',
    '/wall/layout.js': 'layout.js',
    '/wall/tokens.css': 'tokens.css',
    '/wall/themes.json': 'themes.json',
    '/wall/wall-fonts.css': '@fonts/css',
    '/wall/fonts/geist.woff2': 'fonts/Geist.woff2',
    '/wall/fonts/geistmono.woff2': 'fonts/GeistMono.woff2',
    '/wall/fonts/ibmplexmono-regular.woff2': 'fonts/IBMPlexMono-Regular.woff2',
    '/wall/fonts/ibmplexmono-medium.woff2': 'fonts/IBMPlexMono-Medium.woff2',
    '/wall/fonts/ibmplexmono-semibold.woff2': 'fonts/IBMPlexMono-SemiBold.woff2',
    '/wall/tex/noise.svg': 'tex/noise.svg',
    '/wall/theme/{name}.css': '@theme/css',
    '/wall/theme/fonts/f{index}.woff2': '@theme/font',
    '/wall/theme/tex/t{index}.{raster}': '@theme/texture',
    '/api/wall/layout': '@api/layout',
    '/api/wall/panel/{panel}': '@api/panel',
    WALL_LEAVE_PATH: '@gate/leave',
    '/__boxmunge/wall/session.js': '@gate/session-script',
    '/__boxmunge/wall/footer': '@gate/footer',
}
WALL_FILE_TABLE.update({f'/wall/panels/{name}.js': f'panels/{name}.js' for name in (
    'stat', 'sparkline', 'heading', 'health-strip', 'table', 'timeline', 'status-grid', 'chart', 'feed')})
WALL_FILE_TABLE.update({f'/wall/icons/{name}.svg': f'icons/{name}.svg' for name in (
    'box', 'stat', 'chart', 'list', 'heading', 'info', 'ok', 'warn', 'fail', 'check', 'unknown', 'shield', 'archive')})
_TOKENS = {'name': r'[a-z0-9][a-z0-9_-]{0,47}', 'index': r'[0-9]{1,2}',
           'raster': r'(?:png|webp)', 'panel': r'[a-z][a-z0-9_-]{0,62}'}


def _pattern(path):
    pattern = re.escape(path)
    for token, value in _TOKENS.items():
        pattern = pattern.replace(re.escape('{'+token+'}'), value)
    return re.compile(pattern)


WALL_PATTERNS = tuple(_pattern(path) for path in WALL_FILE_TABLE)
WALL_ALIASES = {path: file for path, file in WALL_FILE_TABLE.items() if not file.startswith('@')}


SCREEN_ONLY_PREFIXES = ('/wall/', '/api/wall/')


def screen_only(uris):
    """True when any forwarded URI is a screen-only route: the gate then decides from
    the screen cookie alone and never from an owner session in the same browser."""
    return any(isinstance(uri, str) and uri.startswith(SCREEN_ONLY_PREFIXES) for uri in uris)


def wall_path_allowed(uri):
    if (not isinstance(uri, str) or not re.fullmatch(r'[a-z0-9/._-]+', uri)
            or '//' in uri or '..' in uri):
        return False
    return any(pattern.fullmatch(uri) for pattern in WALL_PATTERNS)
