# SPDX-License-Identifier: Apache-2.0
import subprocess
import http.client
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from pathlib import Path

import pytest

from gate.app import Gate
from tests.test_gate import KEY, TOKEN, headers


@pytest.mark.parametrize('value', [{'theme': 'graphite'}, {'mode': 'dark'}])
def test_gate_refuses_an_incomplete_appearance_contract(value):
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, lambda *args: value, KEY, TOKEN)
    missing = 'mode' if 'theme' in value else 'theme'
    with pytest.raises(RuntimeError, match=missing):
        gate.handle('GET', '/login', headers(), b'')


def test_gate_refuses_a_template_without_the_appearance_marker(tmp_path, monkeypatch):
    (tmp_path / 'index.html').write_text('<html><body>Missing appearance marker</body></html>')
    monkeypatch.setattr('gate.app.ASSETS', tmp_path)
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}},
                lambda *args: {'theme': 'fathom', 'mode': 'light'}, KEY, TOKEN)
    with pytest.raises(RuntimeError, match='appearance marker'):
        gate.handle('GET', '/login', headers(), b'')


@pytest.mark.parametrize('route, fault', [
    (route, fault) for route in ('/login', '/api/context')
    for fault in ('theme', 'mode', 'marker', 'object', 'theme_type', 'mode_type')
    if fault != 'marker' or route == '/login'
])
def test_gate_contract_faults_are_clear_server_errors_over_http(fault, route, tmp_path, monkeypatch):
    from gate.app import Server
    value = {'theme': 'fathom', 'mode': 'light'}
    if fault == 'marker':
        (tmp_path / 'index.html').write_text('<html>Broken template</html>')
        monkeypatch.setattr('gate.app.ASSETS', tmp_path)
    elif fault == 'object':
        value = []
    elif fault.endswith('_type'):
        value[fault.removesuffix('_type')] = 42
    else:
        del value[fault]
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, lambda *a: value, KEY, TOKEN)
    with Server(('127.0.0.1', 0), gate) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .05}, daemon=True)
        worker.start()
        client = http.client.HTTPConnection(*server.server_address, timeout=3)
        try:
            client.request('GET', route, headers=headers())
            response = client.getresponse()
            body = json.loads(response.read())
            assert response.status == 500
            assert fault.removesuffix('_type') in body['error']
            assert ('Restore' if fault == 'marker' else 'Apid') in body['error']
            if fault != 'marker':
                assert 'matching gate release' in body['error']
                assert gate._appearance_value is None
        finally:
            client.close()
            server.shutdown()
            worker.join(3)


@pytest.mark.parametrize('cached', [None, {'theme': 'fathom', 'mode': 'light'}])
def test_stalled_refresh_serves_last_good_or_initial_default_and_warns_once(monkeypatch, caplog, cached):
    monkeypatch.setattr('gate.app.APPEARANCE_WAIT_TIMEOUT', .01)
    clock = [100.0]
    monkeypatch.setattr('gate.app.time', SimpleNamespace(monotonic=lambda: clock[0]))
    entered, release = threading.Event(), threading.Event()
    stall = False
    good = {'theme': 'fathom', 'mode': 'light'}
    def apid(*args):
        if stall:
            entered.set()
            assert release.wait(3)
        return good
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, apid, KEY, TOKEN)
    if cached:
        assert gate.appearance() == cached
        clock[0] += 5
    stall = True
    with ThreadPoolExecutor(max_workers=1) as pool:
        for turn in range(2):
            entered.clear()
            release.clear()
            leader = pool.submit(gate.appearance)
            try:
                assert entered.wait(2)
                for _ in range(2):
                    expected = good if cached or turn else {'theme': 'graphite', 'mode': 'dark'}
                    assert gate.appearance() == expected
                assert not leader.done()
                assert gate._appearance_value == (good if cached or turn else None)
                assert gate._appearance_until <= clock[0]
                assert gate._appearance_pending is not None
                warnings = [record for record in caplog.records if record.levelname == 'WARNING']
                assert len(warnings) == turn + 1
                assert 'appearance' in warnings[-1].message.lower()
                assert 'stall' in warnings[-1].message.lower()
            finally:
                release.set()
            assert leader.result(timeout=2) == good
            assert gate.appearance() == good
            clock[0] += 5


@pytest.mark.parametrize('error', [OSError('disconnected'), ValueError('invalid RPC')])
def test_gate_does_not_hide_unrelated_appearance_errors(error):
    def failed(*args):
        raise error
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, failed, KEY, TOKEN)
    with pytest.raises(type(error), match=str(error)):
        gate.handle('GET', '/login', headers(), b'')


@pytest.mark.parametrize('theme, mode', [('fathom', 'dark'), ('sodium', 'light'), ('phosphor', 'auto')])
def test_gate_renders_only_root_authoritative_appearance(theme, mode):
    calls = []
    def apid(operation, params):
        calls.append((operation, params))
        assert operation == 'appearance.get' and params == {}
        return {'theme': theme, 'mode': mode}
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {'ui.example.com': 'dashboard'}}, apid, KEY, TOKEN)
    status, _, raw = gate.handle('GET', '/login', {**headers(), 'X-Boxmunge-Theme': 'evil'}, b'')
    assert status == 200 and f'data-theme="{theme}" data-mode="{mode}"'.encode() in raw
    assert b'evil' not in raw and calls == [('appearance.get', {})]
    assert all(marker in raw for marker in (b'id="title" data-protected', b'id="plan" class="bm-code" data-protected',
                                          b'id="continue" class="bm-btn" data-protected'))
    assert gate.handle('POST', '/api/appearance.set', headers(csrf=True), b'{}')[0] == 404


def test_browser_mode_and_glass_overrides_do_not_change_box_preferences():
    script = r'''
const vm = require('node:vm'), fs = require('node:fs'), assert = require('node:assert/strict');
const source = fs.readFileSync('gate/static/appearance.js', 'utf8');
for (const boxMode of ['dark', 'light', 'auto']) {
  const callbacks = {};
  const mode = {addEventListener: (event, callback) => callbacks.mode = callback};
  const glass = {addEventListener: (event, callback) => callbacks.glass = callback};
  const root = {dataset: {theme: 'phosphor', mode: boxMode}};
  const saved = new Map();
  const context = {document: {querySelector: () => root, getElementById: id => id === 'browser-mode' ? mode : glass},
    localStorage: {getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value)}};
  vm.runInNewContext(source, context);
  assert.equal(root.dataset.mode, boxMode); // auto remains device-driven CSS.
  mode.value = 'light'; callbacks.mode(); assert.equal(root.dataset.mode, 'light');
  mode.value = 'dark'; callbacks.mode(); assert.equal(root.dataset.mode, 'dark');
  mode.value = 'box'; callbacks.mode(); assert.equal(root.dataset.mode, boxMode);
  glass.checked = true; callbacks.glass(); assert.equal(root.dataset.glass, 'off');
  glass.checked = false; callbacks.glass(); assert.equal(root.dataset.glass, undefined);
  assert.equal(root.dataset.theme, 'phosphor');
  saved.set('boxmunge-mode', 'light'); saved.set('boxmunge-glass', 'off');
  vm.runInNewContext(source, context);
  assert.equal(root.dataset.mode, 'light'); assert.equal(root.dataset.glass, 'off');
}
'''
    result = subprocess.run(['node', '-e', script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_gate_component_css_uses_tokens_without_theme_selectors_and_honours_accessibility():
    css = Path('gate/static/gate.css').read_text()
    assert 'data-theme' not in css and '--bm-' in css
    assert not __import__('re').search(r'#[0-9a-fA-F]{3,8}\b', css)
    assert 'prefers-reduced-transparency: reduce' in css and 'prefers-reduced-motion: reduce' in css
    assert '.bm[data-glass="off"]' in css


def test_generated_assets_are_served_only_from_the_gate_manifest():
    gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, lambda *_: {}, KEY, TOKEN)
    for name, mime in [('tokens.css', 'text/css'), ('fonts.css', 'text/css'), ('Geist.woff2', 'font/woff2')]:
        status, result, body = gate.handle('GET', '/' + name, headers(), b'')
        assert status == 200 and result['Content-Type'] == mime and body
    assert gate.handle('GET', '/../../config/ui.json', headers(), b'')[0] == 404
    assert gate.handle('GET', '/unlisted.woff2', headers(), b'')[0] == 404
    assert gate.handle('GET', '/tokens.css', headers('ui.example.com'), b'')[0] == 403
    css = Path('gate/static/tokens.css').read_text()
    assert '@media (prefers-color-scheme: light)' in css and '.bm[data-mode="auto"]' in css
