# SPDX-License-Identifier: Apache-2.0
"""The status screen asset boundary uses the gate's single route table."""
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import pytest

from gate.wall_paths import WALL_ALIASES, WALL_FILE_TABLE, wall_path_allowed
from plugins import wall_assets
from plugins.wall_theme import ThemeSource

ROOT = Path(__file__).resolve().parents[1] / 'plugins/dashboard-starter'


def source(**overrides):
    files = {
        'tokens.css': b'.bm[data-theme="custom"]{--bm-text:white}',
        'fonts.css': b'@font-face{src:url("fonts/Mixed.woff2?sha256=' + b'a' * 64 + b'")}',
        'theme.css': b'.bm{background:url("tex/Grain.webp")} @import "https://bad.test/a"; '
                     b'.bm{a:url(https://bad.test/a);b:url(data:image/png,aaa);c:url(../private)}',
        'fonts/Mixed.woff2': b'font', 'tex/Grain.webp': b'texture',
    }
    files.update(overrides)
    calls = []

    def read(path):
        calls.append(path)
        name = path.removeprefix('/v1/themes/custom/')
        kind = {'.css': 'text/css', '.woff2': 'font/woff2', '.webp': 'image/webp'}[Path(name).suffix]
        return files[name], kind
    return ThemeSource('custom', read), calls


def test_every_shipped_alias_resolves_and_revalidates():
    for path, file in WALL_ALIASES.items():
        assert (ROOT / file).is_file(), (path, file)
        status, headers, body = wall_assets.serve(path, {}, None)
        assert status == 200 and body, path
        headers = dict(headers)
        assert headers['Cache-Control'] == 'no-cache'
        assert headers['ETag'].startswith('"')
        assert wall_assets.serve(path, {'if-none-match': 'W/' + headers['ETag']}, None)[0] == 304
        assert wall_assets.serve(path, {'If-None-Match': '"old", ' + headers['ETag']}, None)[2] == b''


@pytest.mark.parametrize('path', ['/wall/editor.js', '/wall/appearance.js', '/wall/fonts/', '/wall/panels/',
    '/wall/Main.js', '/wall/../wall/main.js', '/wall/%6dain.js', '/wall//main.js',
    '/wall/main.js?v=1', '/wall/main.js?', '/wall/theme/custom.css?', '/favicon.ico?x', '/wall/main.js#x'])
def test_noncanonical_or_unlisted_asset_is_refused(path):
    assert wall_assets.serve(path, {}, None)[0] == 404


def test_other_dispatchers_keep_their_routes():
    for path in ['/api/wall/layout', '/api/wall/panel/count', '/api/status',
                 '/__boxmunge/wall/session.js', '/index.html']:
        assert wall_assets.serve(path, {}, None) is None
    assert wall_assets.serve('/', {}, None)[:2] == (303, [('Location', '/wall/'), ('Cache-Control', 'no-cache')])


def test_active_theme_only_and_indexed_assets():
    theme, calls = source()
    css = wall_assets.serve('/wall/theme/custom.css', {}, theme)[2].decode()
    assert '/wall/theme/fonts/f0.woff2' in css and '/wall/theme/tex/t0.webp' in css
    assert not any(text in css for text in ['@import', 'bad.test', 'data:', '../', '?sha256', 'Mixed'])
    assert wall_assets.serve('/wall/theme/fonts/f0.woff2', {}, theme)[2] == b'font'
    assert wall_assets.serve('/wall/theme/tex/t0.webp', {}, theme)[2] == b'texture'
    for path in ['/wall/theme/other.css', '/wall/theme/fonts/f1.woff2', '/wall/theme/fonts/f00.woff2',
                 '/wall/theme/tex/t0.png']:
        assert wall_assets.serve(path, {}, theme)[0] == 404
    assert not any('private' in call or 'bad.test' in call for call in calls)


@pytest.mark.parametrize('bad', ['oversize', 'type', 'utf8'])
def test_theme_reads_are_bounded_and_typed(bad):
    def read(path):
        return (b'x' * (1024 * 1024 + 1) if bad == 'oversize' else b'\xff' if bad == 'utf8' else b'',
                'application/json' if bad == 'type' else 'text/css')
    assert wall_assets.serve('/wall/theme/custom.css', {}, ThemeSource('custom', read))[0] == 503


def test_binary_theme_reads_are_bounded_and_typed():
    theme, _ = source(**{'fonts/Mixed.woff2': b'x' * (1024 * 1024 + 1)})
    assert wall_assets.serve('/wall/theme/fonts/f0.woff2', {}, theme)[0] == 503
    theme, _ = source()
    original = theme.read
    theme.read = lambda path: (b'font', 'text/html') if path.endswith('.woff2') else original(path)
    assert wall_assets.serve('/wall/theme/fonts/f0.woff2', {}, theme)[0] == 503


def test_page_css_fonts_and_script_requests_stay_in_table():
    paths = []

    class Page(HTMLParser):
        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            for key in ('src', 'href'):
                if key in attrs:
                    paths.append(urljoin('/wall/', attrs[key]))
    Page().feed((ROOT / 'wall.html').read_text())
    theme, _ = source()
    for path in list(paths) + ['/wall/theme/custom.css']:
        if path.endswith('.css'):
            status, _, body = wall_assets.serve(path, {}, theme)
            assert status == 200
            for target in re.findall(r'url\([\s\'"]*([^\s)\'"]+)', body.decode()):
                paths.append(urljoin(path, target))
    script = (ROOT / 'wall.js').read_text()
    paths += re.findall(r'"(/(?:api/wall|wall)/[^"`]+)"', script)
    paths = [path + 'count' if path.endswith('/panel/') else path + 'custom.css' if path == '/wall/theme/' else path for path in paths]
    for path in paths:
        assert not urlsplit(path).query and '?' not in path
        assert wall_path_allowed(path), path
    assert all(file.startswith('@') or (ROOT / file).is_file() for file in WALL_FILE_TABLE.values())
    assert '/wall/wall-fonts.css' in paths
    assert not re.search(r'appearance.js|editor.js|app.js', (ROOT / 'wall.html').read_text())


def test_wall_pulses_stop_and_job_spinners_are_stepped():
    wall = (ROOT / 'wall.css').read_text()
    assert re.search(r'\.bm-hero\[data-live\]\)::after\{animation-iteration-count:\d+\}', wall)
    assert re.search(r'\[data-attn\].*::after\{animation:none\}', wall)
    for name, rule in (('app.css', r'\.spin\{[^}]*animation:spin [^;}]*steps\('), ('app.css', r'\.busy::before\{[^}]*animation:spin [^;}]*steps\('),
                       ('sheets.css', r'\.prog\.run i\{[^}]*animation:prog [^;}]*steps\(')):
        assert re.search(rule, (ROOT / name).read_text()), rule


def test_wall_css_uses_theme_tokens_and_readable_colours():
    css = (ROOT / 'wall.css').read_text()
    assert 'prefers-reduced-motion' in css
    assert not re.search(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(', css)
    from boxmunge.theme_contrast import colour, contrast, surfaces
    import json
    themes = json.loads(Path('src/boxmunge/theme_tokens.json').read_text())['themes']
    for variants in themes.values():
        for mode in ('dark', 'light'):
            tokens = variants[mode]
            for name in ['text', 'text-2']:
                assert min(contrast(colour(tokens[name]), surface) for surface in surfaces(tokens)) >= 4.5


def test_theme_foreign_references_and_import_forms_are_removed():
    theme, calls = source(**{'theme.css': b'@IMPORT url("https://bad.test/a");'
        b'@import "other.css" screen;'
        b'.bm{a:URL("/api/themes/other/tex/Other.png");'
        b'b:url("fonts/Bad.woff2?x=1");c:url("//bad.test/a");'
        b'd:url("/api/themes/custom/tex/Grain.webp")}'} )
    css = wall_assets.serve('/wall/theme/custom.css', {}, theme)[2].decode()
    assert 'bad.test' not in css and 'other.css' not in css and 'Bad.woff2' not in css
    assert '/wall/theme/tex/t0.webp' in css and '@import' not in css.lower()
    assert len(calls) == 3


def test_combined_theme_output_is_bounded():
    theme, _ = source(**{'tokens.css': b' ' * (600 * 1024), 'fonts.css': b' ' * (600 * 1024)})
    assert wall_assets.serve('/wall/theme/custom.css', {}, theme)[0] == 503


def test_upstream_http_failure_is_a_loud_unavailable_asset():
    import http.client

    def read(path):
        raise http.client.RemoteDisconnected('upstream closed')
    assert wall_assets.serve('/wall/theme/custom.css', {}, ThemeSource('custom', read))[0] == 503
