# SPDX-License-Identifier: Apache-2.0
"""Opt-in headless load through a recording gate/starter stub; requires sockets."""
import base64
import json
import os
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from gate.wall_paths import wall_path_allowed
from plugins.wall_assets import serve
from plugins.wall_theme import ThemeSource

pytestmark = [pytest.mark.integration, pytest.mark.skipif(
    os.environ.get('BOXMUNGE_WALL_BROWSER_TEST') != '1', reason='opt-in: browser/sockets')]
ROOT = Path(__file__).resolve().parents[1] / 'plugins/dashboard-starter'
PNG = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=')


def test_headless_all_themes_request_only_the_shared_table():
    playwright = pytest.importorskip('playwright.sync_api')
    seen = []
    selected = 'graphite'
    files = {
        'tokens.css': b'.bm[data-theme="custom"]{--bm-font-sans:"ScreenFont"}',
        'fonts.css': b'@font-face{font-family:"ScreenFont";src:url("fonts/Mixed.woff2")}',
        'theme.css': b'.bm[data-theme="custom"]{background-image:url("tex/Grain.png")}',
        'fonts/Mixed.woff2': (ROOT / 'fonts/Geist.woff2').read_bytes(), 'tex/Grain.png': PNG,
    }

    def theme_read(path):
        name = path.removeprefix('/v1/themes/custom/')
        return files[name], {'.css': 'text/css', '.woff2': 'font/woff2', '.png': 'image/png'}[Path(name).suffix]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            response = serve(self.path, self.headers, ThemeSource('custom', theme_read))
            if self.path == '/api/wall/layout':
                response = 200, [('Content-Type', 'application/json')], json.dumps({'ok': True, 'data': {
                    'layout': {'error': None, 'document': {'id': 'office', 'title': 'Office',
                        'grid': {'columns': 12, 'density': 'regular'}, 'panels': [
                            {'id': 'count', 'type': 'stat', 'title': 'Checks', 'at': {'x': 0, 'y': 0, 'w': 12, 'h': 1},
                             'source': {'box': 'health.get'}, 'show': 'exit_code', 'format': 'number'}]}},
                    'appearance': {'theme': selected, 'mode': 'dark'},
                    'expires': (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()}}).encode()
            elif self.path == '/api/wall/panel/count':
                response = 200, [('Content-Type', 'application/json')], b'{"ok":true,"data":{"exit_code":0}}'
            status, headers, body = response or (404, [], b'Unknown route')
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with playwright.sync_playwright() as browser_tools:
            browser = browser_tools.chromium.launch(headless=True)
            try:
                for selected in ('graphite', 'fathom', 'sodium', 'phosphor', 'custom'):
                    page = browser.new_page(viewport={'width': 1920, 'height': 1080})
                    errors = []
                    page.on('pageerror', lambda error: errors.append(str(error)))
                    page.on('console', lambda message: errors.append(message.text) if message.type == 'error' else None)
                    page.goto(f'http://127.0.0.1:{server.server_port}/wall/')
                    page.wait_for_function('document.querySelector("#wall").dataset.theme === ' + json.dumps(selected))
                    page.wait_for_function('document.querySelector("#wall-grid").getAttribute("aria-busy") === "false"')
                    page.evaluate('document.fonts.ready')
                    assert not errors, errors
                    assert page.locator('#wall-grid button,#wall-grid a,#wall-grid details').count() == 0
                    page.close()
            finally:
                browser.close()
        assert '/wall/theme/fonts/f0.woff2' in seen and '/wall/theme/tex/t0.png' in seen
        assert all('?' not in path and wall_path_allowed(path) for path in seen), seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
