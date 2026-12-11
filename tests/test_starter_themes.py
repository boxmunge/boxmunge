# SPDX-License-Identifier: Apache-2.0
import io
from types import SimpleNamespace

import pytest

from plugins import dev_server


def handler(monkeypatch, target, raw, content_type='text/css', status=200):
    sent, lanes, calls = [], [], []
    class Response(io.BytesIO):
        def __init__(self):
            super().__init__(raw)
            self.status = status
        def getheader(self, key, default=None):
            return content_type if key == 'Content-Type' else default
    class Connection:
        def __init__(self, path): pass
        def request(self, *args, **kwargs): calls.append(args)
        def getresponse(self): return Response()
        def close(self): pass
    monkeypatch.setattr(dev_server, 'UnixConnection', Connection)
    from contextlib import contextmanager
    @contextmanager
    def lane(name):
        lanes.append(name)
        yield
    h = object.__new__(dev_server.Handler)
    h.path = target
    h.server = SimpleNamespace(api_socket='unused', budget=SimpleNamespace(lane=lane), production=True)
    h._allowed = lambda **kwargs: True
    h._send = lambda status, body, mime, **kw: sent.append((status, body, mime))
    h._json = lambda status, doc: sent.append((status, doc, 'application/json'))
    h.do_GET()
    return sent, lanes, calls


@pytest.mark.parametrize('asset,mime', [('tokens.css', 'text/css'), ('fonts.css', 'text/css'), ('theme.css', 'text/css'), ('fonts/x.woff2', 'font/woff2'), ('tex/x.png', 'image/png'), ('tex/x.webp', 'image/webp')])
def test_theme_assets_relay_bytes_on_read_lane(monkeypatch, asset, mime):
    sent, lanes, calls = handler(monkeypatch, '/api/themes/custom-theme/' + asset, b'asset', mime)
    assert sent == [(200, b'asset', mime)]
    assert lanes == ['read'] and calls[0] == ('GET', '/v1/themes/custom-theme/' + asset)


def test_theme_catalog_uses_read_lane(monkeypatch):
    sent, lanes, calls = handler(monkeypatch, '/api/themes', b'{"ok":true,"data":{"themes":[]}}', 'application/json')
    assert lanes == ['read'] and calls[0][:2] == ('GET', '/v1/themes')
    assert sent[0][0] == 200


@pytest.mark.parametrize('mime,raw', [('text/html', b'<script>'), ('text/css', b'x' * (1024 * 1024 + 1))])
def test_asset_relay_refuses_wrong_type_and_oversize(monkeypatch, mime, raw):
    sent, _, _ = handler(monkeypatch, '/api/themes/custom-theme/tokens.css', raw, mime)
    assert sent[0][0] == 502


@pytest.mark.parametrize('asset', ['index.json', '../x', 'fonts/x.svg', 'fonts/x.woff2/extra'])
def test_asset_relay_refuses_outside_allowlist(monkeypatch, asset):
    sent, lanes, calls = handler(monkeypatch, '/api/themes/custom-theme/' + asset, b'no')
    assert sent[0][0] == 404 and not lanes and not calls


def test_starter_csp_has_no_unsafe_inline():
    h = object.__new__(dev_server.Handler)
    h.server = SimpleNamespace()
    h.path = '/'
    h.wfile = io.BytesIO()
    captured = {}
    h.send_response = lambda *a: None
    h.send_header = captured.__setitem__
    h.end_headers = lambda: None
    h._send(200, b'page', 'text/html')
    assert 'unsafe-inline' not in captured['Content-Security-Policy']
    assert "style-src 'self'" in captured['Content-Security-Policy']


def test_layout_script_precedes_every_editor_script():
    import re
    from pathlib import Path
    scripts = re.findall(r'<script src="([^"]+)"', Path('plugins/dashboard-starter/index.html').read_text())
    assert all(scripts.index('/layout.js') < scripts.index(name) for name in scripts if name.startswith('/editor'))
