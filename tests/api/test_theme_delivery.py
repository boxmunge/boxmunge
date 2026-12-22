# SPDX-License-Identifier: Apache-2.0
import io
import os
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest

from boxmunge import theme_store
from boxmunge.api import appearance, root_state
from boxmunge.api.principal import Principal
from boxmunge.api.result import ActionError
from boxmunge.api.server import ApiApp, _RequestHandler
from boxmunge.api.sessions import make_proof
from boxmunge.api.ui_api import GateApiApp, UiService
from boxmunge.health_checks.appearance import check_appearance
from boxmunge.theme_package import validate_package
from tests.api.test_appearance import observe_only, PLUGIN
from tests.api import test_plugin_authorization as shared
from tests.theme_helpers import package, font

system = shared.system


@pytest.fixture
def installed(paths, tmp_path, monkeypatch):
    monkeypatch.setattr(theme_store, 'OWNER', os.geteuid())
    root, doc = package(tmp_path)
    font(root, doc)
    (root / 'tex').mkdir()
    (root / 'tex/x.png').write_bytes(b'\x89PNG\r\n\x1a\nrest')
    (root / 'tex/x.webp').write_bytes(b'RIFF\x04\x00\x00\x00WEBP')
    theme_store.install(paths, validate_package(root))
    return paths.root / 'ui/themes/custom-theme'


def test_routes_admit_plugin_and_gate_but_refuse_unknown(system, paths, installed):
    invoker, auth, _ = observe_only(system, paths)
    for app in (ApiApp(invoker, PLUGIN, mode='installed'), GateApiApp(invoker.paths, UiService(auth))):
        status, body = app.handle('GET', '/v1/themes', None)
        assert status == 200
        records = body['data']['themes']
        assert len([r for r in records if r['builtin']]) == 4
        assert next(r for r in records if r['id'] == 'custom-theme') == {
            'id': 'custom-theme', 'name': 'Custom theme', 'version': '1.2.3', 'licence': 'MIT', 'builtin': False}
        status, asset = app.handle('GET', '/v1/themes/custom-theme/tokens.css', None)
        assert status == 200 and asset.body == (installed / 'tokens.css').read_bytes()
        assert asset.headers['Content-Type'] == 'text/css'
        assert asset.headers['Cache-Control'] == 'no-cache'
        pinned_status, pinned = app.handle('GET', asset.headers['Content-Location'], None)
        assert pinned_status == 200 and pinned.body == asset.body
        assert 'immutable' in pinned.headers['Cache-Control']
    app = ApiApp(invoker, Principal.plugin('unknown'), mode='installed')
    for target in ('/v1/themes', '/v1/themes/custom-theme/tokens.css'):
        assert app.handle('GET', target, None)[0] == 403
    assert {'themes.list', 'themes.asset'} <= {r['name'] for r in invoker.catalog(PLUGIN)}


@pytest.mark.parametrize('asset', ['index.json', 'theme.json', '../appearance.json', 'fonts/../tokens.css', 'fonts/x.woff2/extra', '%2e%2e/tokens.css', 'fonts/OFL.txt'])
def test_asset_paths_refused(system, paths, installed, asset):
    invoker, _, _ = observe_only(system, paths)
    status, result = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', '/v1/themes/custom-theme/' + asset, None)
    assert status == 404 and result['error']['message']


@pytest.mark.parametrize('identity', ['graphite', 'absent'])
def test_absent_and_builtin_refused(system, paths, installed, identity):
    invoker, _, _ = observe_only(system, paths)
    assert ApiApp(invoker, PLUGIN, mode='installed').handle('GET', f'/v1/themes/{identity}/tokens.css', None)[0] == 404


@pytest.mark.parametrize('damage', ['sha', 'symlink', 'oversize', 'directory-link', 'fifo'])
def test_broken_listed_not_selectable_and_assets_refused(system, paths, installed, damage, tmp_path):
    target = installed / ('fonts/x.woff2' if damage == 'directory-link' else 'tokens.css')
    if damage == 'sha':
        target.write_bytes(b'x' * target.stat().st_size)
    elif damage == 'oversize':
        target.write_bytes(b'x' * (1024 * 1024 + 1))
    elif damage == 'directory-link':
        import shutil
        shutil.rmtree(installed / 'fonts')
        (installed / 'fonts').symlink_to(tmp_path)
    else:
        target.unlink()
        if damage == 'fifo':
            os.mkfifo(target)
        else:
            target.symlink_to(tmp_path / 'outside')
    invoker, _, session = observe_only(system, paths)
    app = ApiApp(invoker, PLUGIN, mode='installed')
    record = next(r for r in app.handle('GET', '/v1/themes', None)[1]['data']['themes'] if r['id'] == 'custom-theme')
    assert not record['builtin']
    assert 'error' in record
    assert 'error' in theme_store.listing(paths)[0]
    assert app.handle('GET', '/v1/themes/custom-theme/' + str(target.relative_to(installed)), None)[0] == 404
    with pytest.raises(ActionError):
        invoker.invoke('appearance.set', {'theme': 'custom-theme', 'mode': 'dark'}, PLUGIN,
                       session_proof=make_proof(shared.KEY, session, 'dashboard'))


def test_set_custom_and_health_error_after_damage(system, paths, installed):
    invoker, _, session = observe_only(system, paths)
    params = {'theme': 'custom-theme', 'mode': 'auto'}
    assert invoker.invoke('appearance.set', params, PLUGIN, session_proof=make_proof(shared.KEY, session, 'dashboard')).data == params
    assert appearance.read(paths) == params
    assert check_appearance(paths).status == 'ok'
    (installed / 'tokens.css').unlink()
    assert appearance.read(paths) == params  # Consumers need the selected ID to report the fallback.
    health = check_appearance(paths)
    assert health.status == 'error' and 'custom-theme' in health.detail and 'Run ui theme list over SSH' in health.detail and 'sudo' not in health.detail


@pytest.mark.parametrize('first', ['set', 'remove'])
def test_set_remove_serialized(paths, installed, monkeypatch, first):
    entered, release, second_started = threading.Event(), threading.Event(), threading.Event()
    original = theme_store._locked
    count = 0
    @contextmanager
    def paused(ui, **kwargs):
        nonlocal count
        with original(ui, **kwargs):
            count += 1
            if count == 1:
                entered.set()
                assert release.wait(3)
            yield
    monkeypatch.setattr(theme_store, '_locked', paused)
    @contextmanager
    def selected():
        with root_state.lock(root_state.path(paths, 'appearance.lock')):
            yield appearance.stored(paths).get('theme')
    def run(which):
        if which != first:
            second_started.set()
        try:
            if which == 'set':
                appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})
            else:
                theme_store.remove(paths, 'custom-theme', selected)
        except (ActionError, ValueError) as exc:
            return str(exc)
        return 'done'
    with ThreadPoolExecutor(max_workers=2) as pool:
        one = pool.submit(run, first)
        assert entered.wait(2)
        two = pool.submit(run, 'remove' if first == 'set' else 'set')
        assert second_started.wait(2) and not two.done()
        release.set()
        assert one.result(3) == 'done'
        assert two.result(3) != 'done'
    assert installed.exists() == (first == 'set')


def test_digest_urls_never_serve_another_revision(system, paths, installed):
    invoker, _, _ = observe_only(system, paths)
    app = ApiApp(invoker, PLUGIN, mode='installed')
    status, doc = app.handle('GET', '/v1/themes/custom-theme/tokens.css?sha256=' + '0' * 64, None)
    assert status == 404 and doc['error']['message']


def test_missing_selected_custom_theme_is_health_error(paths, installed):
    appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})
    import shutil
    shutil.rmtree(installed)
    health = check_appearance(paths)
    assert health.status == 'error' and 'Run ui theme list over SSH' in health.detail and 'sudo' not in health.detail
    assert appearance.read(paths)['theme'] == 'custom-theme'


def test_http_binary_response_keeps_bytes_and_headers(system, paths, installed):
    invoker, _, _ = observe_only(system, paths)
    status, asset = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', '/v1/themes/custom-theme/tokens.css', None)
    handler = object.__new__(_RequestHandler)
    handler.close_connection = True
    handler.wfile = io.BytesIO()
    sent = {}
    handler.send_response = lambda status: sent.update(status=status)
    handler.send_header = sent.__setitem__
    handler.end_headers = lambda: None
    handler._respond(status, asset)
    assert handler.wfile.getvalue() == asset.body
    assert sent['Content-Type'] == 'text/css' and sent['Content-Length'] == str(len(asset.body))
    assert sent['ETag'] == asset.headers['ETag']


def test_custom_theme_delivery_over_gate_socket(system, paths, installed, sock_path):
    from gate.app import Gate
    from gate.client import Apid
    from tests.api.unix_http import serving, UnixHTTPConnection
    from tests.test_gate import KEY, TOKEN, headers
    invoker, auth, _ = observe_only(system, paths)
    appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})
    with serving(GateApiApp(invoker.paths, UiService(auth)), sock_path):
        connection = UnixHTTPConnection(sock_path)
        try:
            connection.request('GET', '/v1/themes/custom-theme/fonts/x.woff2')
            response = connection.getresponse()
            assert response.status == 200 and response.getheader('Content-Type') == 'font/woff2'
            assert response.read() == (installed / 'fonts/x.woff2').read_bytes()
        finally:
            connection.close()
        gate = Gate({'auth_host': 'auth.example.com', 'hosts': {}}, Apid(str(sock_path)), KEY, TOKEN)
        assert b'data-theme="custom-theme"' in gate.handle('GET', '/login', headers(), b'')[2]
        (installed / 'theme.css').unlink()
        gate._appearance_until = 0
        assert b'data-theme="graphite"' in gate.handle('GET', '/login', headers(), b'')[2]
        assert check_appearance(paths).status == 'error'


@pytest.mark.parametrize('name,content_type', [('tokens.css', 'text/css'), ('fonts.css', 'text/css'),
    ('theme.css', 'text/css'), ('fonts/x.woff2', 'font/woff2'), ('tex/x.png', 'image/png'), ('tex/x.webp', 'image/webp')])
def test_asset_content_types_are_fixed(system, paths, installed, name, content_type):
    invoker, _, _ = observe_only(system, paths)
    status, asset = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', '/v1/themes/custom-theme/' + name, None)
    assert status == 200 and asset.body == (installed / name).read_bytes()
    assert asset.headers['Content-Type'] == content_type


@pytest.mark.parametrize('name', ['theme.css', 'tex/x.png', 'tex/x.webp'])
def test_gate_asset_boundary_keeps_plugin_access(system, paths, installed, name):
    invoker, auth, _ = observe_only(system, paths)
    target = '/v1/themes/custom-theme/' + name
    status, doc = GateApiApp(invoker.paths, UiService(auth)).handle('GET', target, None)
    assert status == 404 and doc['error']['message']
    status, asset = ApiApp(invoker, PLUGIN, mode='installed').handle('GET', target, None)
    assert status == 200 and asset.body == (installed / name).read_bytes()


def test_custom_selection_write_error_surfaces(paths, installed, monkeypatch):
    def failing(*args):
        raise OSError('disk full')
    monkeypatch.setattr(root_state, 'write', failing)
    with pytest.raises(OSError, match='disk full'):
        appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})


def test_listing_reports_same_size_content_damage(paths, installed):
    target = installed / 'tokens.css'
    target.write_bytes(b'x' * target.stat().st_size)
    record = theme_store.listing(paths)[0]
    assert record['id'] == 'custom-theme'
    assert 'sha256' in record['error']


@pytest.mark.parametrize('read', ['selection', 'listing', 'asset'])
def test_two_readers_share_lock_and_remove_waits(paths, installed, read):
    second_entered, removing, removed = threading.Event(), threading.Event(), threading.Event()
    @contextmanager
    def selected():
        yield None
    def reader():
        if read == 'selection':
            with theme_store.locked(paths):
                second_entered.set()
        else:
            if read == 'listing':
                theme_store.listing(paths)
            else:
                theme_store.read_asset(paths, 'custom-theme', 'tokens.css')
            second_entered.set()
    def remove():
        removing.set()
        theme_store.remove(paths, 'custom-theme', selected)
        removed.set()
    with ThreadPoolExecutor(max_workers=2) as pool:
        with theme_store.locked(paths):
            two = pool.submit(reader)
            shared = second_entered.wait(0.5)
            deletion = pool.submit(remove)
            assert removing.wait(2)
            assert not removed.wait(0.1)
        two.result(3)
        deletion.result(3)
    assert shared, 'readers must hold the themes lock concurrently'
    assert removed.is_set() and not installed.exists()


@pytest.mark.parametrize('name', ['theme.css', 'tex/x.png'])
def test_gate_socket_refuses_dashboard_assets(system, paths, installed, sock_path, name):
    from tests.api.unix_http import call, serving
    invoker, auth, _ = observe_only(system, paths)
    with serving(GateApiApp(invoker.paths, UiService(auth)), sock_path):
        status, doc = call(sock_path, 'GET', '/v1/themes/custom-theme/' + name)
        assert status == 404 and doc['error']['message']
