# SPDX-License-Identifier: Apache-2.0
"""Layout data is bounded, read-only, grant-scoped and never interpreted as markup."""
import copy
import hashlib
import io
import json
import os
import re
from pathlib import Path
import subprocess
import threading
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from plugins import dashboard_layouts as layouts
from plugins import dev_server
from plugins.routes import post_route

ASSETS = Path(__file__).resolve().parents[1] / 'plugins/dashboard-starter'


def example():
    return {'format': 'boxmunge.layout/1', 'id': 'shop', 'title': 'Shop',
        'grid': {'columns': 12, 'density': 'compact'}, 'scope': 'project',
        'panels': [{'id': 'count', 'type': 'stat', 'title': 'Orders', 'at': {'x': 0, 'y': 0, 'w': 4, 'h': 1},
            'source': {'app': '@scope', 'data': 'summary'}, 'show': 'orders', 'format': 'number',
            'live': 'app.shop.changed', 'ext': {'vendor': {'marker': '@scope', 'enabled': False, 'value': ''}}}]}


def test_q4_shape_and_shipped_layouts_are_valid():
    assert layouts.validate_layout(example()) == example()
    records = layouts.load_layouts(ASSETS, ASSETS / 'absent')['layouts']
    assert {record['id'] for record in records} == {'overview', 'project-ops'}
    assert all(record['error'] is None for record in records)
    schema = json.loads((ASSETS / 'layout.schema.json').read_text())
    assert schema['properties']['format']['const'] == 'boxmunge.layout/1'
    assert schema['additionalProperties'] is False
    assert schema['properties']['panels']['items']['additionalProperties'] is False


@pytest.mark.parametrize('kind', ['line', 'area', 'bar'])
@pytest.mark.parametrize('minimum', ['zero', 'auto'])
def test_chart_options_match_schema_and_validator(kind, minimum):
    from jsonschema import Draft202012Validator
    document = example()
    document['panels'][0].update(type='chart', kind=kind, y=minimum)
    Draft202012Validator(json.loads((ASSETS / 'layout.schema.json').read_text())).validate(document)
    assert layouts.validate_layout(document) is document


@pytest.mark.parametrize('panel_type', ['chart', 'sparkline'])
@pytest.mark.parametrize('format', ['number', 'bytes', 'duration', 'percent', 'time', 'text'])
def test_chart_formats_and_defaults(panel_type, format):
    from jsonschema import Draft202012Validator
    document = example()
    document['panels'][0].update(type=panel_type, format=format)
    assert layouts.validate_layout(document) is document
    Draft202012Validator(json.loads((ASSETS / 'layout.schema.json').read_text())).validate(document)


@pytest.mark.parametrize('panel_type, options', [
    ('chart', {'kind': 'pie'}), ('chart', {'y': 'negative'}),
    ('chart', {'kind': None}), ('chart', {'y': 0}),
    ('sparkline', {'kind': 'line'}), ('sparkline', {'y': 'auto'}),
    ('stat', {'kind': 'line'}), ('table', {'y': 'zero'}),
    ('chart', {'format': 'currency'}), ('sparkline', {'format': 'currency'}),
])
def test_chart_options_rejected_by_schema_and_validator(panel_type, options):
    from jsonschema import Draft202012Validator
    document = example()
    document['panels'][0].update(type=panel_type, **options)
    with pytest.raises(ValueError):
        layouts.validate_layout(document)
    assert list(Draft202012Validator(json.loads((ASSETS / 'layout.schema.json').read_text())).iter_errors(document))


def test_chart_assets_are_registered():
    for panel_type in ('chart', 'sparkline'):
        path = f'/panels/{panel_type}.js'
        assert dev_server.ASSETS[path] == (path[1:], 'text/javascript; charset=utf-8')


@pytest.mark.parametrize('mutate', [
    lambda doc: doc.update(url='https://example.com'),
    lambda doc: doc.update(title='<script>alert(1)</script>'),
    lambda doc: doc.update(title='ftp://example.com'),
    lambda doc: doc.update(scope=None),
    lambda doc: doc['panels'][0].update(ext={'CSS': 'display:none'}),
    lambda doc: doc['panels'][0].update(ext={'safe': 'url(https://example.com)'}),
    lambda doc: doc['panels'][0].update(ext={'number': float('inf')}),
    lambda doc: doc['panels'][0]['at'].update(w=13),
    lambda doc: doc['panels'].append(copy.deepcopy(doc['panels'][0])),
    lambda doc: doc['panels'][0].pop('source'),
])
def test_layout_refuses_markup_urls_unknown_fields_and_ambiguous_shapes(mutate):
    document = example()
    mutate(document)
    with pytest.raises(ValueError):
        layouts.validate_layout(document)


def test_data_scheme_is_refused_but_a_title_with_data_colon_is_fine():
    document = example()
    for fine in ('Backup data: daily', 'Data: in/out', 'Data: read/write', 'Metadata: 5/10', 'data: a/b c'):
        document['panels'][0]['title'] = fine
        assert layouts.validate_layout(document) is document, fine
    for bad in ('data:text/html,x', 'DATA:;base64,xx', 'javascript:alert(1)', 'data: text/html,x', 'data:text/html;base64,xx', 'data: text/plain ,x', 'data:  ;x', 'VBScript:msgbox(1)'):
        document['panels'][0]['title'] = bad
        with pytest.raises(ValueError):
            layouts.validate_layout(document)


def test_heading_uses_exactly_one_source_like_other_panels():
    document = example()
    document['panels'][0]['type'] = 'heading'
    document['panels'][0].pop('show')
    document['panels'][0].pop('format')
    assert layouts.validate_layout(document) is document
    del document['panels'][0]['source']
    with pytest.raises(ValueError, match='exactly one'):
        layouts.validate_layout(document)


def test_override_wins_is_marked_and_ext_and_file_are_preserved(tmp_path):
    original = json.loads((ASSETS / 'layouts/overview.json').read_text())
    original['title'] = 'Shop overview'
    original['panels'][0]['ext'] = {'marker': '@scope', 'unknown': {'values': [True, 5, '']}}
    path = tmp_path / 'overview.json'
    raw = json.dumps(original, indent=4).encode()
    path.write_bytes(raw)
    before = hashlib.sha256(raw).hexdigest()
    selected = next(record for record in layouts.load_layouts(ASSETS, tmp_path)['layouts'] if record['id'] == 'overview')
    assert selected['override'] and selected['document'] == original
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    assert selected['document']['panels'][0]['ext'] == original['panels'][0]['ext']


@pytest.mark.parametrize('raw', ['{"title":"first","title":"second"}', '[' * 2000 + '0' + ']' * 2000, '{"ext":1e999}', 'x' * (256 * 1024 + 1)])
def test_bad_override_is_visible_without_losing_other_layouts(tmp_path, raw):
    (tmp_path / 'overview.json').write_text(raw)
    records = layouts.load_layouts(ASSETS, tmp_path)['layouts']
    bad = next(record for record in records if record['id'] == 'overview')
    assert bad['override'] and bad['error'] and bad['document'] is None
    assert any(record['id'] == 'project-ops' and record['document'] for record in records)


def test_linked_override_is_broken_without_following_or_rewriting(tmp_path):
    target = tmp_path / 'target'
    raw = json.dumps(example())
    target.write_text(raw)
    (tmp_path / 'overview.json').symlink_to(target)
    record = next(record for record in layouts.load_layouts(ASSETS, tmp_path)['layouts'] if record['id'] == 'overview')
    assert record['error'] and record['document'] is None
    assert target.read_text() == raw


def test_read_is_bounded_even_if_file_grows_after_stat(tmp_path, monkeypatch):
    path = tmp_path / 'overview.json'
    path.write_text('{}')
    target = path.stat().st_ino
    original = os.fstat
    changed = False
    def stat_then_grow(fd):
        nonlocal changed
        value = original(fd)
        if not changed and value.st_ino == target:
            changed = True
            path.write_bytes(b' ' * (256 * 1024 + 10))
        return value
    monkeypatch.setattr(layouts.os, 'fstat', stat_then_grow)
    record = next(record for record in layouts.load_layouts(ASSETS, tmp_path)['layouts'] if record['id'] == 'overview')
    assert 'exceeds 256 KiB' in record['error']


def test_fixed_appearance_and_parameterized_platform_routes():
    assert post_route('/api/appearance', {'theme': 'fathom', 'mode': 'dark'}, fixture=False) == (
        '/v1/actions/appearance.set', {'params': {'theme': 'fathom', 'mode': 'dark'}})
    with pytest.raises(ValueError):
        post_route('/api/appearance', {'theme': 'fathom', 'mode': 'dark', 'approval_id': 'x'}, fixture=False)
    params = {'project': 'shop', 'ref': 'v2'}
    assert post_route('/api/platform-action', {'action': 'project.deploy', 'params': params}, fixture=False) == (
        '/v1/actions/project.deploy', {'params': params})
    with pytest.raises(ValueError):
        post_route('/api/platform-action', {'action': 'anything.execute', 'params': params}, fixture=False)


def test_appearance_adapter_forwards_existing_session_proof_without_approval(monkeypatch):
    sent = []
    class Response(io.BytesIO):
        status = 200
        def getheader(self, name, default=''):
            return 'application/json'
    class Connection:
        def __init__(self, path): pass
        def request(self, method, target, *, body, headers):
            sent.append((method, target, json.loads(body)))
        def getresponse(self):
            return Response(b'{"ok":true,"data":{"theme":"fathom","mode":"dark"}}')
        def close(self): pass
    monkeypatch.setattr(dev_server, 'UnixConnection', Connection)
    target, document = post_route('/api/appearance', {'theme': 'fathom', 'mode': 'dark'}, fixture=False)
    result = dev_server.request_api('socket', 'POST', target, document=document, proof='existing.session.proof')
    assert result['data'] == {'theme': 'fathom', 'mode': 'dark'}
    assert sent == [('POST', '/v1/actions/appearance.set', {'params': {'theme': 'fathom', 'mode': 'dark'}, 'session_proof': 'existing.session.proof'})]


def test_browser_app_adapter_preserves_payload_and_does_not_generate_non_app_frames():
    body = {'api_version': '1.0', 'ok': True, 'data': {'count': 4}}
    generated = dev_server.browser_app_frame('app.shop.changed', [json.dumps(body).encode()])
    assert generated.startswith(b'event: app\ndata: ')
    parsed = json.loads(generated.split(b'data: ', 1)[1])['data']
    assert parsed == {'project': 'shop', 'stream_event': 'app.shop.changed', 'payload': {'count': 4}}
    assert not dev_server.browser_app_frame('snapshot', [json.dumps(body).encode()])
    assert not dev_server.browser_app_frame('app.shop.changed', [b'{"ok":false}'])


@pytest.mark.parametrize('script', ['starter_actions_sheets.cjs', 'starter_alerts.cjs', 'starter_app_panels.cjs', 'starter_charts.cjs', 'starter_editor.cjs', 'starter_editor_r4.cjs', 'starter_editor_r5.cjs', 'starter_editor_prefetch.cjs', 'starter_home.cjs', 'starter_layouts.cjs', 'starter_live_charts.cjs', 'starter_project.cjs', 'starter_read_error_text.cjs', 'starter_reads.cjs', 'starter_render_wait.cjs', 'starter_schedule.cjs', 'starter_screens.cjs', 'starter_settings_shell.cjs', 'starter_share.cjs', 'starter_store.cjs', 'starter_wall.cjs', 'starter_wall_poll.cjs'])
def test_starter_browser_contracts(script):
    result = subprocess.run(['node', 'tests/' + script], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize('raw, force_recursion', [
    (b'id: cursor\nevent: app.shop.changed\ndata: {"ok":true,"data":{"count":4}}\n\n', False),
    (b'event: app.shop.changed\ndata: not JSON\n\n', False),
    (b'event: app.shop.changed\ndata: {"ok":true,"data":"\xff"}\n\n', False),
    (b'event: app.\xff.changed\ndata: {}\n\n', False),
    (b'event: app.shop.changed\ndata: {"ok":true}\n\n', False),
    (b'event: app.shop.changed\ndata: {"ok":true,"data":0}\n\n', True),
], ids=['valid', 'invalid_json', 'invalid_payload_utf8', 'invalid_event_name', 'ok_without_data', 'deep_json'])
def test_sse_adapter_delivers_frames_or_a_clean_upstream_error(monkeypatch, raw, force_recursion):
    if force_recursion:
        def recursive_json(*args, **kwargs):
            raise RecursionError('JSON parser recursion limit')
        monkeypatch.setattr(dev_server.json, 'loads', recursive_json)
    handler = relay_app_stream(monkeypatch, raw)
    result = handler.wfile.getvalue()
    if b'"count":4' in raw:
        assert result.startswith(raw)
        assert result.count(b'event: app.shop.changed\n') == 1
        assert result.count(b'event: app\n') == 1
        assert b'"stream_event": "app.shop.changed"' in result
        assert b'outside' not in result
    else:
        assert result.count(b'event: api_error\n') == 1
        assert b'"ok": false' in result
        assert b'Invalid app event frame:' in result
        if raw == b'event: app.shop.changed\ndata: {"ok":true}\n\n':
            assert b'app.shop.changed' in result and b'missing data' in result
            assert b'disconnected' not in result
        assert b'event: app\n' not in result
    assert handler.server.streams == set() and handler.close_connection


def relay_app_stream(monkeypatch, raw):
    class Response(io.BytesIO):
        status = 200
        def getheader(self, name):
            return 'text/event-stream'
    class Peer:
        def settimeout(self, value): pass
        def dup(self): return self
        def close(self): pass
    class Connection:
        def __init__(self, path):
            self.sock, self.stream_transport = Peer(), None
        def request(self, *args, **kwargs): pass
        def getresponse(self): return Response(raw)
        def close(self): pass
    monkeypatch.setattr(dev_server, 'UnixConnection', Connection)
    handler = object.__new__(dev_server.Handler)
    handler.server = SimpleNamespace(api_socket='unused', streams=set(), stream_lock=threading.Lock(), closing=threading.Event(), budget=dev_server.Budget())
    handler.headers = SimpleNamespace(get_all=lambda key: None)
    handler.wfile = io.BytesIO()
    handler.send_response = lambda *args: None
    handler.send_header = lambda *args: None
    handler.end_headers = lambda: None
    handler._stream(urlsplit('/api/live'))
    return handler


def test_missing_app_data_names_the_malformed_frame():
    with pytest.raises(ValueError, match='app.shop.changed.*missing data'):
        dev_server.browser_app_frame('app.shop.changed', [b'{"ok":true}'])


def test_unrelated_relay_key_error_is_not_hidden_as_a_disconnect(monkeypatch):
    def broken_adapter(*args):
        raise KeyError('adapter implementation bug')
    monkeypatch.setattr(dev_server, 'browser_app_frame', broken_adapter)
    with pytest.raises(KeyError, match='adapter implementation bug'):
        relay_app_stream(monkeypatch, b'event: app.shop.changed\ndata: {"ok":true,"data":0}\n\n')


def test_layout_and_static_routes_use_real_preview_and_local_font_csp(tmp_path):
    from tests.test_dashboard_starter import preview, fetch
    with preview(tmp_path) as (socket, server):
        server.layout_overrides = tmp_path / 'overrides'
        server.layout_overrides.mkdir()
        document = json.loads((ASSETS / 'layouts/overview.json').read_text())
        document['title'] = 'Shop operations'
        (server.layout_overrides / 'overview.json').write_text(json.dumps(document))
        status, _, raw = fetch(socket, server, '/api/layouts')
        assert status == 200
        record = next(item for item in json.loads(raw)['data']['layouts'] if item['id'] == 'overview')
        assert record['override'] and record['document']['title'] == 'Shop operations'
        for target in ('/layout.js', '/panels/stat.js', '/panels/chart.js', '/panels/sparkline.js', '/layouts/overview.json', '/layout.schema.json', '/themes.json', '/fonts.css', '/tokens.css', '/icons/ok.svg'):
            status, headers, raw = fetch(socket, server, target)
            assert status == 200, (target, raw)
            csp = dict(headers)['Content-Security-Policy']
            assert "font-src 'self'" in csp and "img-src 'self'" in csp
        assert fetch(socket, server, '/panels/../routes.py')[0] == 400
        assert fetch(socket, server, '/api/layouts?path=/etc/passwd')[0] == 400


def test_component_css_has_no_token_blocks_or_reference_sheet_classes():
    css = (ASSETS / 'style.css').read_text()
    assert 'data-theme=' not in css
    assert '--bm-bg:' not in css
    for value in ('.bm-spec', '.bm-sheet-h', '.bm-swatch', '.bm-preview', '.bm-designwrap'):
        assert value not in css
    assert 'prefers-reduced-transparency' in css and 'prefers-reduced-motion' in css
    html = (ASSETS / 'index.html').read_text()
    assert 'class="bm"' in html and 'data-theme="graphite" data-mode="dark"' in html
    # The gate's plan page is the one confirmation: the owner page has no confirm dialog of its own.
    assert '<dialog' not in html and 'Confirm action' not in html


def test_editor_assets_and_accessible_responsive_controls():
    # The editor loads lazily in customise mode: index.html loads customise.js, which loads the rest.
    html = (ASSETS / 'index.html').read_text()
    assert dev_server.ASSETS['/customise.js'] == ('customise.js', 'text/javascript; charset=utf-8')
    assert '/customise.js' in html
    # The renderer file list (style.css, layout.js, panels) lives in core.js as BM.panelFiles; the editor files in customise.js.
    loader = (ASSETS / 'core.js').read_text() + (ASSETS / 'customise.js').read_text()
    for name in ('style.css', 'layout.js', 'editor-strings.js', 'editor-grid.js', 'editor-form.js', 'editor.js', 'editor.css'):
        assert dev_server.ASSETS['/' + name][0] == name
        assert (ASSETS / name).is_file()
        assert f'"/{name}"' in loader
    assert loader.index('"/layout.js"') < loader.index('"/editor.js"')
    css = (ASSETS / 'editor.css').read_text()
    assert 'dialog:not([open])' in css
    assert '@container bm (width < 720px)' in css
    assert 'prefers-reduced-motion' in css and 'prefers-reduced-transparency' in css
    assert 'data-glass="off"' in css and ':focus-visible' in css
    assert 'touch-action:none' in css


def test_editor_tools_and_scroll_cues_use_readable_theme_tokens():
    css = (ASSETS / 'editor.css').read_text()
    assert '.bm-editor-panel-tools{position:relative' in css
    assert '.bm-editor-panel-tools{visibility:hidden}' not in css
    assert 'scrollbar-color:var(--bm-text-2) var(--bm-surface-solid)' in css
    assert re.search(r'\.bm-editor-overflow\{[^}]*padding-inline-end:', css)
    assert '::-webkit-scrollbar-thumb{background:var(--bm-text-2)}' in css
    assert 'color:var(--bm-text);border:var(--bm-bw) solid var(--bm-text-2)' in css
    assert 'forced-colors:active' in css
    assert not re.search(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(', css)


def test_closed_dialog_stays_hidden_despite_component_display():
    import re
    # style.css still styles dialogs for the lazily loaded editor; a closed one must not show.
    css = (ASSETS / 'style.css').read_text()
    assert re.search(r'\.bm-dialog:not\(\[open\]\)\s*\{\s*display:\s*none\s*[;}]', css)


def test_owner_page_loads_its_own_token_only_styles():
    import re
    html = (ASSETS / 'index.html').read_text()
    # The owner page loads app.css and the screen sheets; style.css and starter.css serve walls and the editor.
    assert '/style.css' not in html and '/starter.css' not in html
    for name in ('app.css', 'home.css', 'share.css', 'project.css', 'settings.css', 'sheets.css', 'screens.css', 'views.css'):
        assert dev_server.ASSETS['/' + name] == (name, 'text/css; charset=utf-8')
        assert '/' + name in html
        css = (ASSETS / name).read_text()
        # Colours come from tokens; only the scrim's and a knob shadow's black are literal.
        assert not re.search(r'#[0-9a-fA-F]{3,8}\b', re.sub(r'#000[0-9a-fA-F]?\b', '', css)), name
        assert not re.search(r'\brgba?\(|\bhsla?\(|@import', css), name
    for name in ('core.js', 'store.js', 'strings.js', 'charts.js', 'actions.js', 'sheets.js', 'shell.js', 'share-model.js', 'share.js', 'schedule.js', 'home.js',
                 'appdata.js', 'project.js', 'alerts.js', 'settings.js', 'views.js', 'customise.js', 'main.js'):
        assert dev_server.ASSETS['/' + name] == (name, 'text/javascript; charset=utf-8')
        assert '/' + name in html
    assert not re.search(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(', css), 'the gate takes theme tokens only'


def test_panel_content_cannot_cause_horizontal_page_overflow():
    css = (ASSETS / 'style.css').read_text()
    for selector in (r'\.bm-panel', r'\.bm-panel__body'):
        rules = re.findall(selector + r'\s*\{([^}]+)\}', css)
        assert any('overflow-wrap:break-word' in rule and 'word-break:normal' in rule and 'min-width:0' in rule for rule in rules)
    assert re.search(r'\.bm-stat__value\s*\{[^}]*overflow-wrap:anywhere', css)
    assert re.search(r'\.bm-panel\s*\{[^}]*overflow-x:clip', css)
    assert not re.search(r'\.bm-chart__y\s*\{[^}]*margin:-', css)


def test_dialog_backdrop_is_solid_without_transparency():
    css = (ASSETS / 'starter.css').read_text()
    assert '.bm[data-glass="off"] #layout-editor dialog::backdrop' in css
    assert '.bm #layout-editor dialog::backdrop' in css
    for prefix in (r'\.bm\[data-glass="off"\]', r'@media \(prefers-reduced-transparency:reduce\)'):
        assert re.search(prefix + r'[^}]*dialog::backdrop[^}]*backdrop-filter:none[^}]*background:var\(--bm-bg\)', css)


def test_edit_rows_grow_to_fit_content_and_keep_cues_inside():
    css = (ASSETS / 'editor.css').read_text()
    assert 'grid-auto-rows:minmax(160px,auto)' in css
    assert re.search(r'\.bm-grid\[data-editing="true"\] \.bm-panel__body\{[^}]*flex-shrink:0', css)
    assert re.search(r'\.bm-editor-overflow\{[^}]*max-width:100%', css)
    assert 'grid-column:1/-1' in (ASSETS / 'starter.css').read_text()


@pytest.mark.parametrize('theme', ['graphite', 'fathom', 'sodium', 'phosphor'])
@pytest.mark.parametrize('mode', ['dark', 'light'])
def test_dialog_uses_readable_theme_text_and_background(theme, mode):
    from boxmunge.theme_contrast import colour, contrast, surfaces, over
    css = (ASSETS / 'style.css').read_text()
    assert re.search(r'\.bm-dialog\{[^}]*color:var\(--bm-text\)', css)
    assert re.search(r'\.bm-dialog\{[^}]*background:var\(--bm-surface\)', css)
    tokens = json.loads(Path('src/boxmunge/theme_tokens.json').read_text())['themes'][theme][mode]
    assert min(contrast(colour(tokens['text']), surface) for surface in surfaces(tokens)) >= 4.5
    assert contrast(colour(tokens['on-accent']), colour(tokens['accent'])) >= 4.5
    editor_css = (ASSETS / 'editor.css').read_text()
    assert 'background:color-mix(in srgb,var(--bm-danger) 10%,var(--bm-surface-solid))' in editor_css
    danger = colour(tokens['danger'])
    assert min(contrast(danger, over((*danger[:3], .1), surface)) for surface in surfaces(tokens)) >= 4.5


def test_editor_state_and_responsive_controls_use_theme_tokens():
    css = (ASSETS / 'editor.css').read_text()
    assert '[aria-pressed="true"]' in css and 'var(--bm-on-accent)' in css
    assert re.search(r'\.bm-editor-control\{[^}]*flex:0 1', css)
    css = (ASSETS / 'starter.css').read_text()
    assert re.search(r'\.bm-tabs\{[^}]*flex-wrap:wrap[^}]*overflow:visible', css)


def test_status_screen_assets_tokens_and_narrow_keyboard_controls():
    html = (ASSETS / 'index.html').read_text()
    for name, mime in [('screens.js', 'text/javascript'),
                       ('screens-strings.js', 'text/javascript'), ('screens.css', 'text/css')]:
        assert dev_server.ASSETS['/' + name] == (name, mime + '; charset=utf-8')
        assert '/' + name in html
    css = (ASSETS / 'screens.css').read_text()
    assert not re.search(r'#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(|url\(|@import', css)
    # Controls come from app.css (.btn/.ibtn, 40 px targets under 640 px); the list only lays them out.
    assert re.search(r'@media \(max-width:640px\)\{.*?\.scr-acts \.ibtn\{width:var\(--bm-ctl-h\);height:var\(--bm-ctl-h\)', css, re.S)
    assert re.search(r'\.scr-l\{[^}]*overflow-wrap:anywhere', css)
    assert re.search(r'\.scr-code\{[^}]*overflow-wrap:anywhere', css)
    assert re.search(r'\.scr-sub\{[^}]*flex-wrap:wrap', css)


@pytest.mark.parametrize('theme', ['graphite', 'fathom', 'sodium', 'phosphor'])
@pytest.mark.parametrize('mode', ['dark', 'light'])
def test_status_screen_text_controls_errors_and_focus_have_aa_contrast(theme, mode):
    from boxmunge.theme_contrast import colour, contrast, over, surfaces
    from boxmunge.theme_values import resolve_mode
    raw = json.loads(Path('src/boxmunge/theme_tokens.json').read_text())['themes'][theme][mode]
    resolve = resolve_mode(raw)
    tokens = {name: resolve(name) for name in raw}
    text = colour(tokens['text'])
    backgrounds = surfaces(tokens)
    backgrounds += [over(colour(tokens[name]), surface)
                    for name in ('code-bg', 'raised') for surface in surfaces(tokens)]
    assert min(contrast(text, surface) for surface in backgrounds) >= 4.5
    css = (ASSETS / 'screens.css').read_text()
    # The one-time pairing link sits on code-bg in the theme's text colour (both checked above);
    # the list is token-only so every theme keeps that contrast.
    assert re.search(r'\.scr-code\{[^}]*background:var\(--bm-code-bg\)', css)
    assert '.scr-err{' in css
    assert not re.search(r'#[0-9a-fA-F]{3,6}\b|rgba?\(', css)
    assert min(contrast(text, surface) for surface in surfaces(tokens)) >= 3


def test_round_three_compact_toolbar_stat_overflow_and_narrow_entry():
    css = (ASSETS / 'editor.css').read_text()
    assert re.search(r'\[data-kind="stat"\] \.bm-panel__body\{[^}]*overflow:visible', css)
    css = (ASSETS / 'starter.css').read_text()
    assert re.search(r'@container bm \(width < 720px\)\{[^}]*#edit-layout-entry\{display:none', css)


@pytest.mark.parametrize('kind', ['hardlink', 'directory', 'oversized'])
def test_layout_file_refusals_distinguish_safety_from_size(tmp_path, kind):
    path = tmp_path / 'overview.json'
    if kind == 'hardlink':
        target = tmp_path / 'target'
        target.write_text(json.dumps(example()))
        path.hardlink_to(target)
    elif kind == 'directory':
        path.mkdir()
    else:
        path.write_bytes(b' ' * (256 * 1024 + 1))
    record = next(item for item in layouts.load_layouts(ASSETS, tmp_path)['layouts'] if item['id'] == 'overview')
    assert ('exceeds 256 KiB' in record['error']) is (kind == 'oversized')
    assert 'Download is unavailable' in record['error']
    if kind == 'hardlink':
        assert 'plain file with one link' in record['error']


def test_editor_handles_keep_a_touch_minimum_independent_of_density():
    css = (ASSETS / 'editor.css').read_text()
    rule = re.search(r'\.bm-grid\[data-editing="true"\] :is\(\.bm-handle,\.bm-resize\)\{([^}]+)\}', css)[1]
    assert 'min-width:44px' in rule and 'min-height:44px' in rule
    assert 'padding-inline-end:calc(max(44px,var(--bm-s4) * 2) + var(--bm-s2))' in css


def test_the_editor_form_title_pattern_matches_the_layout_validators():
    import re
    from pathlib import Path
    source = (Path(layouts.__file__).parent / 'dashboard-starter' / 'editor-form.js').read_text()
    literal = re.search(r'value\.length > 256 \|\| /(.+?)/i\.test\(value\)', source).group(1)
    assert literal.replace('\\/', '/') == layouts.UNSAFE.pattern
