# SPDX-License-Identifier: Apache-2.0
"""Headless load against a recording gate/starter stub; requires a browser.

Not run in the source sandbox: browser/Docker. With Playwright and Chromium
already available, run pytest -m integration tests/integration/test_wall_page_allowlist.py.
No browser or dependency is installed by this test.
"""
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from gate.wall_paths import wall_path_allowed

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2] / 'plugins/dashboard-starter'
ORIGIN = 'https://screen.example'
BUILTINS = json.loads((ROOT / 'themes.json').read_text())['themes']
REQUIRED = os.environ.get('BOXMUNGE_REQUIRE_INTEGRATION') == '1'


@pytest.fixture(scope='module')
def browser():
    if importlib.util.find_spec('playwright') is None:
        # CI's integration image has no browser, so this is skipped there even under
        # BOXMUNGE_REQUIRE_INTEGRATION; the fast static parse (tests/test_wall_assets_browser.py)
        # runs everywhere and the VM gate runs this headless load against a real box.
        pytest.skip('Headless browser unavailable: Playwright is not installed')
    from playwright.sync_api import Error, sync_playwright
    with sync_playwright() as playwright:
        try:
            instance = playwright.chromium.launch(headless=True)
        except Error as exc:
            if REQUIRED:
                pytest.fail(f'BOXMUNGE_REQUIRE_INTEGRATION=1 but Chromium cannot start: {exc}')
            pytest.skip(f'Headless Chromium unavailable: {exc}')
        try:
            yield instance
        finally:
            instance.close()


class RecordingStub:
    """Gate-stamped headers and fixed starter assets, with bound API fixtures."""

    def __init__(self, theme):
        from plugins.wall_theme import ThemeSource
        self.theme = theme
        self.seen = []
        self.expires = (datetime.now(timezone.utc) + timedelta(days=3)).isoformat()
        font = (ROOT / 'fonts/Geist.woff2').read_bytes()
        png = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
        self.files = {
            'tokens.css': (b'.bm[data-theme="custom"]{--bm-font-sans:ScreenCustom,sans-serif}', 'text/css'),
            'fonts.css': (b'@font-face{font-family:ScreenCustom;src:url("fonts/MixedCase.woff2")}', 'text/css'),
            'theme.css': (b'.bm[data-theme="custom"]{background-image:url("tex/Texture.png")}', 'text/css'),
            'fonts/MixedCase.woff2': (font, 'font/woff2'),
            'tex/Texture.png': (png, 'image/png'),
        }
        self.custom = ThemeSource('custom', lambda path: self.files[path.removeprefix('/v1/themes/custom/')])
        self.layout = {'format': 'boxmunge.layout/1', 'id': 'screen', 'title': 'Office status',
            'grid': {'columns': 12, 'density': 'regular'}, 'panels': [
                {'id': 'count', 'type': 'stat', 'title': 'Count', 'at': {'x': 0, 'y': 0, 'w': 6, 'h': 1},
                 'source': {'app': 'shop', 'data': 'summary'}, 'show': 'count'},
                {'id': 'readings', 'type': 'chart', 'title': 'Readings', 'at': {'x': 6, 'y': 0, 'w': 6, 'h': 2},
                 'source': {'app': 'shop', 'data': 'summary'}, 'show': 'count'},
            ]}

    def serve(self, route):
        from plugins import wall_assets
        request = route.request
        parsed = urlsplit(request.url)
        self.seen.append((request.url, request.method))
        canonical = (parsed.scheme == 'https' and parsed.netloc == 'screen.example'
                     and '?' not in request.url and not parsed.fragment
                     and request.method in ('GET', 'HEAD') and wall_path_allowed(parsed.path))
        if not canonical:
            route.fulfill(status=403, content_type='text/plain', body='This status screen cannot do that.')
            return
        headers = {'X-Boxmunge-Wall': 'screen', 'X-Boxmunge-Wall-Expires': self.expires}
        response = wall_assets.serve(parsed.path, headers, self.custom if self.theme == 'custom' else None)
        if response is not None:
            status, output, body = response
            route.fulfill(status=status, headers=dict(output), body=body)
            return
        if parsed.path == '/api/wall/layout':
            data = {'layout': {'document': self.layout, 'error': None, 'revision': 'test'},
                    'appearance': {'theme': self.theme, 'mode': 'dark'}, 'expires': self.expires}
        elif parsed.path in ('/api/wall/panel/count', '/api/wall/panel/readings'):
            data = {'rows': [{'count': 3}, {'count': 4}], 'omitted': 0}
        elif parsed.path == '/__boxmunge/wall/session.js':
            route.fulfill(status=200, content_type='text/javascript', body='"use strict";')
            return
        else:
            route.fulfill(status=404, content_type='text/plain', body='Unknown status screen route.')
            return
        route.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'data': data}))


@pytest.mark.parametrize('theme', [*BUILTINS, 'custom'])
def test_every_browser_request_uses_allowlist_without_query(browser, theme):
    stub = RecordingStub(theme)
    context = browser.new_context(service_workers='block')
    try:
        context.route('**/*', stub.serve)
        page = context.new_page()
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        page.on('console', lambda message: errors.append(message.text) if message.type == 'error' else None)
        page.goto(ORIGIN + '/wall/', wait_until='networkidle')
        page.wait_for_function("document.querySelector('#wall-grid').getAttribute('aria-busy') === 'false'")
        assert page.locator('#wall-title').inner_text() == 'Office status'
        assert page.locator('.bm-panel[data-state="broken"]').count() == 0
        assert page.locator('#wall-grid button, #wall-grid a, #wall-grid input').count() == 0
        page.wait_for_function('(theme) => document.getElementById("wall").dataset.theme === theme', arg=theme)
        # Include the next polling round, not just the initial HTML load.
        page.wait_for_timeout(16000)
        assert sum(urlsplit(url).path == '/api/wall/layout' for url, _ in stub.seen) >= 2
        assert sum(urlsplit(url).path == '/api/wall/panel/count' for url, _ in stub.seen) >= 2
        assert not errors, errors
        assert stub.seen
        for url, method in stub.seen:
            parsed = urlsplit(url)
            assert parsed.scheme == 'https' and parsed.netloc == 'screen.example', url
            assert '?' not in url and not parsed.fragment, url
            assert method in ('GET', 'HEAD') and wall_path_allowed(parsed.path), (method, url)
        if theme == 'custom':
            assert {'/wall/theme/custom.css', '/wall/theme/fonts/f0.woff2',
                    '/wall/theme/tex/t0.png'} <= {urlsplit(url).path for url, _ in stub.seen}
    finally:
        context.close()
