# SPDX-License-Identifier: Apache-2.0
"""Fast reference checks use the same path table as the gate and dispatcher."""
from html.parser import HTMLParser
from pathlib import Path
import re
from urllib.parse import urljoin, urlsplit

import pytest

from gate.wall_paths import WALL_FILE_TABLE, wall_path_allowed

ROOT = Path(__file__).resolve().parents[1] / 'plugins/dashboard-starter'
ORIGIN = 'https://screen.example'
URL = re.compile(r'url\(\s*[\'"]?([^\s)\'"]+)', re.I)
IMPORT = re.compile(r'@import\s+(?:url\(\s*)?[\'"]([^\'"]+)', re.I)


def allowed(reference, base):
    assert '?' not in reference and '#' not in reference, reference
    resolved = urljoin(ORIGIN + base, reference)
    parsed = urlsplit(resolved)
    assert parsed.scheme == 'https' and parsed.netloc == 'screen.example', resolved
    assert '?' not in resolved and not parsed.fragment, resolved
    assert wall_path_allowed(parsed.path), resolved
    return parsed.path


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.references = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for key in ('src', 'href', 'poster', 'data'):
            if key in attrs:
                self.references.append(attrs[key])
        assert 'srcset' not in attrs, 'Parse srcset candidates before adding responsive images.'
        assert 'style' not in attrs, 'Page styles belong in the linked stylesheet.'


def theme_source():
    from plugins.wall_theme import ThemeSource
    files = {
        'tokens.css': (b'.bm[data-theme="custom"]{--bm-text:#fff}', 'text/css'),
        'fonts.css': (b'@font-face{font-family:Screen;src:url("fonts/MixedCase.woff2")}', 'text/css'),
        'theme.css': (b'.bm{background-image:url("tex/Texture.webp")} '
                      b'@import "https://foreign.example/other.css";'
                      b'.bm{mask:url("/api/private?secret=1")}', 'text/css'),
        'fonts/MixedCase.woff2': (b'font', 'font/woff2'),
        'tex/Texture.webp': (b'texture', 'image/webp'),
    }
    return ThemeSource('custom', lambda path: files[path.removeprefix('/v1/themes/custom/')])


def references():
    from plugins import wall_assets
    page = Page()
    page.feed((ROOT / 'wall.html').read_text())
    found = {allowed(ref, '/wall/') for ref in page.references}
    theme = theme_source()
    pending = [path for path in found if path.endswith('.css')] + ['/wall/theme/custom.css']
    visited = set()
    while pending:
        path = pending.pop()
        if path in visited:
            continue
        visited.add(path)
        response = wall_assets.serve(path, {}, theme)
        assert response is not None and response[0] == 200, path
        css = response[2].decode()
        for ref in URL.findall(css) + IMPORT.findall(css):
            target = allowed(ref, path)
            found.add(target)
            if target.endswith('.css'):
                pending.append(target)

    # layout.js supplies shared render helpers. Its owner reader is dormant;
    # the wall entry point makes reads itself and panels never fetch data.
    script = (ROOT / 'wall.js').read_text()
    for _, ref in re.findall(r'''(['"`])((?:/|[a-z]+://)[^\s'"`]+)\1''', script):
        sample = ref + 'sample' if ref.endswith('/panel/') else ref + 'custom.css' if ref == '/wall/theme/' else ref
        found.add(allowed(sample, '/wall/main.js'))
    read_targets = re.findall(r'\bread\(\s*"([^"\n]+)"', script)
    assert set(read_targets) == {'/api/wall/layout', '/api/wall/panel/'}, read_targets
    assert re.findall(r'\bfetch\(\s*([^,\n]+)', script) == ['path']
    for ref in read_targets:
        found.add(allowed(ref + 'sample' if ref.endswith('/panel/') else ref, '/wall/main.js'))
    # The only generated stylesheet name is the validated active theme id.
    theme_targets = re.findall(r'\.href\s*=\s*"([^"\n]+)"\s*\+\s*\w+\s*\+\s*"([^"\n]+)"', script)
    assert theme_targets == [('/wall/theme/', '.css')]
    for prefix, suffix in theme_targets:
        found.add(allowed(prefix + 'custom' + suffix, '/wall/main.js'))
    for path in found.copy():
        if path.startswith('/wall/panels/'):
            panel = (ROOT / WALL_FILE_TABLE[path]).read_text()
            assert not re.search(r'\b(?:fetch|XMLHttpRequest|WebSocket|EventSource)\s*\(', panel), path
    assert not re.search(r'\bBM\.(?:api|source|renderGrid|readRoutes)\b|\b(?:XMLHttpRequest|WebSocket|EventSource)\s*\(', script)
    return found


def test_wall_page_styles_fonts_and_fetches_use_only_shared_paths():
    found = references()
    assert {'/wall/main.js', '/wall/layout.js', '/wall/wall-fonts.css', '/api/wall/layout',
            '/api/wall/panel/sample', '/wall/theme/custom.css', '/wall/theme/fonts/f0.woff2',
            '/wall/theme/tex/t0.webp'} <= found
    assert all(target.startswith('@') or (ROOT / target).is_file() for target in WALL_FILE_TABLE.values())


@pytest.mark.parametrize('reference', ['/api/status', '/wall/main.js?v=1', '/wall/main.js?',
    '/wall/fonts/Geist.woff2', 'https://foreign.example/wall/main.js', 'data:image/png,a',
    '/wall/editor.js', '/wall/panels/', '/wall/main.js#fragment'])
def test_reference_checker_rejects_owner_foreign_or_noncanonical_urls(reference):
    with pytest.raises(AssertionError):
        allowed(reference, '/wall/style.css')


def test_relative_css_paths_resolve_from_the_stylesheet():
    assert allowed('../fonts/geist.woff2', '/wall/theme/custom.css') == '/wall/fonts/geist.woff2'
