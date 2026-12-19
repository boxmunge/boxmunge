# SPDX-License-Identifier: Apache-2.0
"""Bounded active-theme assets with canonical, same-origin status screen names."""
import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from .wall_cache import Cache
from .theme_relay import ASSET, MAX_ASSET, TYPES

URL = re.compile(r'url\(\s*(?:"([^"\r\n]*)"|\'([^\'\r\n]*)\'|([^\s\'"()]*))\s*\)', re.I)
COMMENTS = re.compile(r'/\*.*?\*/', re.S)
IMPORT = re.compile(r'@import\b[^;{}]*(?:;|$)', re.I)


@lru_cache(maxsize=1)
def builtin_themes():
    """The shipped theme names, from the gate's single themes.json."""
    path = Path(__file__).resolve().parents[1] / 'gate' / 'static' / 'themes.json'
    return frozenset(json.loads(path.read_text())['themes'])


def rewrite_css(css, replace):
    """Remove imports and replace each URL; unrecognised CSS escapes fail closed."""
    css = COMMENTS.sub('', css)
    # Installed CSS is validated already. Refuse escapes here as well so an
    # escaped URL function cannot bypass the canonical URL rewrite.
    if '\\' in css or '\x00' in css:
        raise ValueError('Status screen theme CSS contains an unsupported escape.')
    css = IMPORT.sub('', css)
    css = URL.sub(lambda match: replace(next(value for value in match.groups() if value is not None)), css)
    if re.search(r'@import\b|url\s*\(', URL.sub('', css), re.I):
        raise ValueError('Status screen theme CSS contains an incomplete URL or import.')
    return css


@dataclass
class ThemeSource:
    """The selected theme and a bounded read-lane reader.

    read('/v1/themes/<name>/<asset>') returns bytes, exact Content-Type,
    and optionally the upstream ETag. Missing ETags use a content digest.
    Compiled fonts.css and checked theme.css declare the active theme's assets;
    the upstream theme store verifies every declared asset against its index.
    No client path is passed to the reader.
    """
    name: str
    read: Callable[[str], tuple[bytes, str] | tuple[bytes, str, str]]

    cache: Cache = field(default_factory=lambda: Cache(ttl=60, limit=16))
    compiled: Cache = field(default_factory=lambda: Cache(ttl=60, limit=16))

    def _read(self, asset):
        path = f'/api/themes/{self.name}/{asset}'
        if not ASSET.fullmatch(path):
            raise ValueError('Unknown active theme asset.')
        result = self.read('/v1' + path.removeprefix('/api'))
        data, content_type = result[:2]
        if not isinstance(data, bytes) or len(data) > MAX_ASSET:
            raise ValueError('Theme asset exceeds 1 MiB.')
        if content_type != TYPES[asset.rsplit('.', 1)[1]]:
            raise ValueError('Theme asset has an unexpected content type.')
        return data, content_type, result[2] if len(result) > 2 and result[2] else hashlib.sha256(data).hexdigest()

    def _compiled(self):
        def load():
            assets = [self._read(name) for name in ('tokens.css', 'fonts.css', 'theme.css')]
            key = (self.name, *(asset[2] for asset in assets))
            return self.compiled.get(key, lambda: self._compile(assets))
        return self.cache.get(self.name, load)

    def _compile(self, assets):
        css = {name: asset[0].decode('utf-8') for name, asset in zip(('tokens.css', 'fonts.css', 'theme.css'), assets)}
        aliases = {}
        fonts, textures = [], []

        def declared(target):
            parsed = urlsplit(target)
            if parsed.scheme or parsed.netloc or parsed.fragment:
                return None
            if parsed.query and not re.fullmatch(r'sha256=[0-9a-f]{64}', parsed.query):
                return None
            asset = parsed.path
            prefix = f'/api/themes/{self.name}/'
            if asset.startswith(prefix):
                asset = asset[len(prefix):]
            elif asset.startswith('/'):
                return None
            if not ASSET.fullmatch(f'/api/themes/{self.name}/{asset}') or not asset.startswith(('fonts/', 'tex/')):
                return None
            return asset

        def replace(target):
            asset = declared(target)
            if asset is None:
                return 'none'
            if asset not in aliases:
                group = fonts if asset.startswith('fonts/') else textures
                if len(group) >= 100:
                    raise ValueError('Too many status screen theme assets.')
                suffix = asset.rsplit('.', 1)[1]
                alias = f'/wall/theme/fonts/f{len(group)}.woff2' if group is fonts else f'/wall/theme/tex/t{len(group)}.{suffix}'
                group.append(asset)
                aliases[asset] = alias
            return 'url("' + aliases[asset] + '")'

        # Tokens contain no URLs. Only the theme's font and texture declarations
        # introduce indexed aliases, never a client-provided asset name.
        tokens = rewrite_css(css['tokens.css'], lambda target: 'none')
        output = '\n'.join([tokens, rewrite_css(css['fonts.css'], replace), rewrite_css(css['theme.css'], replace)])
        raw = output.encode()
        if len(raw) > MAX_ASSET:
            raise ValueError('Generated status screen theme exceeds 1 MiB.')
        return raw, {alias: asset for asset, alias in aliases.items()}

    def asset(self, path):
        if not re.fullmatch(r'[a-z][a-z0-9-]{1,31}', self.name):
            raise ValueError('Invalid selected theme name.')
        if self.name in builtin_themes():
            raise KeyError(path)
        if path.endswith('.css') and path != f'/wall/theme/{self.name}.css':
            raise KeyError(path)
        css, aliases = self._compiled()
        if path == f'/wall/theme/{self.name}.css':
            return css, 'text/css'
        if path not in aliases:
            raise KeyError(path)
        return self._read(aliases[path])[:2]
