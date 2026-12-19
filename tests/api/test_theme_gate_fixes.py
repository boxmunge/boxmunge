# SPDX-License-Identifier: Apache-2.0
"""Theme reads and selection through the installed host API boundary."""
import errno
import json
import os
import socket
import stat
from types import SimpleNamespace

import pytest

from boxmunge import theme_store
from boxmunge.api import appearance
from boxmunge.api.frontend import Frontend
from boxmunge.api.local_rpc import Client
from boxmunge.api.root_requests import RootRequests
from boxmunge.api.sessions import make_proof
from boxmunge.health_checks.appearance import check_appearance
from tests.api.test_appearance import observe_only, shared
from tests.api.test_theme_delivery import installed as installed, system as system
from tests.userns_helpers import S, ready_box


@pytest.fixture
def readonly_store(paths, installed, monkeypatch):
    ui = paths.root / 'ui'
    ui.chmod(0o555)
    real_open, real_chmod = os.open, os.fchmod
    lock = (ui / '.themes.lock').stat()

    def open_readonly(name, flags, *args, **kwargs):
        if name == '.themes.lock' and flags & (os.O_CREAT | os.O_RDWR | os.O_WRONLY):
            raise OSError(errno.EROFS, 'Read-only file system', name)
        return real_open(name, flags, *args, **kwargs)

    def chmod_readonly(fd, mode):
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (lock.st_dev, lock.st_ino):
            raise OSError(errno.EROFS, 'Read-only file system')
        return real_chmod(fd, mode)

    monkeypatch.setattr(os, 'open', open_readonly)
    monkeypatch.setattr(os, 'fchmod', chmod_readonly)
    yield
    ui.chmod(0o755)


def frontend(system, paths, monkeypatch):
    invoker, _, session = observe_only(system, paths)
    ready_box(paths, monkeypatch)
    requests = RootRequests(SimpleNamespace(invoker=invoker))

    class LocalClient(Client):
        def call(self, operation, fields):
            # Exercise the JSON wire format without binding a socket.
            reply = requests.call(operation, json.loads(json.dumps(fields)), (1, S + 62000, 1))
            return json.loads(json.dumps(reply))

    return Frontend(LocalClient()), session


def test_reader_succeeds_with_readonly_store(paths, installed, readonly_store):
    records = theme_store.listing(paths)
    assert records[0]['id'] == 'custom-theme' and 'error' not in records[0]
    data, _, _ = theme_store.read_asset(paths, 'custom-theme', 'tokens.css')
    assert data == (installed / 'tokens.css').read_bytes()


def test_custom_selection_through_plugin_frontend(system, paths, installed, readonly_store, monkeypatch):
    app, session = frontend(system, paths, monkeypatch)
    params = {'theme': 'custom-theme', 'mode': 'auto'}
    status, reply = app.handle('POST', '/v1/actions/appearance.set', json.dumps({
        'params': params, 'session_proof': make_proof(shared.KEY, session, 'dashboard')}).encode())
    assert status == 200, reply
    assert reply['data'] == params
    assert appearance.read(paths) == params
    assert stat.S_IMODE((paths.config / 'ui-state/appearance.json').stat().st_mode) == 0o600
    assert check_appearance(paths).status == 'ok'


@pytest.mark.parametrize('asset', ['tokens.css', 'fonts.css', 'theme.css', 'fonts/x.woff2', 'tex/x.png'])
def test_plugin_frontend_delivers_assets_and_headers(system, paths, installed, monkeypatch, asset):
    app, _ = frontend(system, paths, monkeypatch)
    status, reply = app.handle('GET', '/v1/themes', None)
    assert status == 200, reply
    assert any(r['id'] == 'custom-theme' for r in reply['data']['themes'])
    status, reply = app.handle('GET', '/v1/themes/custom-theme/' + asset, None)
    assert status == 200, reply
    assert reply.body == (installed / asset).read_bytes()
    assert reply.headers['X-Content-Type-Options'] == 'nosniff'
    status, pinned = app.handle('GET', reply.headers['Content-Location'], None)
    assert status == 200 and pinned.body == reply.body
    assert 'immutable' in pinned.headers['Cache-Control']


@pytest.mark.parametrize('asset', ['tokens.css', 'fonts.css', 'theme.css', 'fonts/x.woff2'])
def test_same_size_damage_is_reported_by_health_and_doctor(paths, installed, asset):
    appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})
    target = installed / asset
    target.write_bytes(b'x' * target.stat().st_size if target.stat().st_size else b'')
    if not target.stat().st_size:
        # Empty stylesheets still have a recorded digest to verify.
        index_file = installed / 'index.json'
        index = json.loads(index_file.read_text())
        index['assets'][asset]['sha256'] = '0' * 64
        index_file.write_text(json.dumps(index))
    for for_doctor in (False, True):
        result = check_appearance(paths, for_doctor=for_doctor)
        assert result.status == 'error'
        assert 'sha256' in result.detail and 'reinstall' in result.detail
        assert 'Run ui theme list over SSH' in result.detail and 'sudo' not in result.detail


@pytest.mark.usefixtures('docker_down')
def test_doctor_output_reports_same_size_damage(paths, installed, capsys):
    from boxmunge.commands.doctor import run_doctor
    appearance.write(paths, {'theme': 'custom-theme', 'mode': 'dark'})
    target = installed / 'tokens.css'
    target.write_bytes(b'x' * target.stat().st_size)
    assert run_doctor(paths, as_json=True) == 1
    record = next(row for row in json.loads(capsys.readouterr().out) if row['name'] == 'Box appearance')
    assert record['status'] == 'FAIL'
    assert 'sha256' in record['detail'] and 'reinstall' in record['detail']


def test_root_reader_opens_existing_private_lock_readonly(paths, installed, readonly_store, monkeypatch):
    lock = paths.root / 'ui/.themes.lock'
    lock.chmod(0o600)
    opened = []
    real_open = os.open

    def track_open(name, flags, *args, **kwargs):
        if name == '.themes.lock':
            opened.append(flags)
        return real_open(name, flags, *args, **kwargs)

    monkeypatch.setattr(os, 'open', track_open)
    assert 'error' not in theme_store.listing(paths)[0]
    assert len(opened) == 1
    assert opened[0] & os.O_ACCMODE == os.O_RDONLY
    assert not opened[0] & os.O_CREAT
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


@pytest.mark.parametrize('read', ['listing', 'asset', 'selection', 'health', 'cli'])
def test_nonroot_reader_never_opens_lock(paths, installed, monkeypatch, read, capsys):
    real_open = os.open
    if read == 'health':
        monkeypatch.setattr(appearance, 'stored', lambda _: {'theme': 'custom-theme', 'mode': 'dark'})
    monkeypatch.setattr(os, 'geteuid', lambda: theme_store.OWNER + 1)

    def forbid_lock(name, flags, *args, **kwargs):
        if name == '.themes.lock':
            pytest.fail('non-root reader opened the private themes lock')
        return real_open(name, flags, *args, **kwargs)

    monkeypatch.setattr(os, 'open', forbid_lock)
    if read == 'listing':
        assert 'error' not in theme_store.listing(paths)[0]
    elif read == 'asset':
        assert theme_store.read_asset(paths, 'custom-theme', 'tokens.css')[0] == (installed / 'tokens.css').read_bytes()
    elif read == 'selection':
        with theme_store.locked(paths) as parent:
            assert theme_store.valid_installed(parent, 'custom-theme')['id'] == 'custom-theme'
    elif read == 'health':
        assert check_appearance(paths).status == 'ok'
    else:
        from boxmunge.commands.ui_theme import run_theme
        run_theme(['list'], paths)
        assert 'custom-theme  Custom theme' in capsys.readouterr().out


def test_second_listing_reuses_unchanged_asset_digests(paths, installed, monkeypatch):
    hashed = []
    real_sha256 = theme_store.hashlib.sha256

    def track_hash(data):
        hashed.append(data)
        return real_sha256(data)

    monkeypatch.setattr(theme_store.hashlib, 'sha256', track_hash)
    records = theme_store.listing(paths)
    assert 'error' not in records[0]
    assert len(hashed) == len(records[0]['assets'])
    hashed.clear()
    assert theme_store.listing(paths) == records
    assert hashed == []


@pytest.mark.parametrize('change', ['mtime', 'inode'])
def test_listing_detects_same_size_damage_after_caching(paths, installed, change):
    assert 'error' not in theme_store.listing(paths)[0]
    target = installed / 'tokens.css'
    before = target.stat()
    data = b'x' * before.st_size
    if change == 'mtime':
        target.write_bytes(data)
        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns + 1_000_000_000))
        assert target.stat().st_ino == before.st_ino
    else:
        replacement = installed / 'replacement.css'
        replacement.write_bytes(data)
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        replacement.replace(target)
        assert target.stat().st_ino != before.st_ino
        assert target.stat().st_mtime_ns == before.st_mtime_ns
    assert 'sha256' in theme_store.listing(paths)[0]['error']


def test_cached_digest_still_checks_current_index(paths, installed):
    assert 'error' not in theme_store.listing(paths)[0]
    index_path = installed / 'index.json'
    index = json.loads(index_path.read_text())
    index['assets']['tokens.css']['sha256'] = '0' * 64
    index_path.write_text(json.dumps(index))
    assert 'sha256' in theme_store.listing(paths)[0]['error']


def test_asset_delivery_verifies_bytes_after_cached_listing(paths, installed):
    assert 'error' not in theme_store.listing(paths)[0]
    target = installed / 'tokens.css'
    before = target.stat()
    target.write_bytes(b'x' * before.st_size)
    os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(ValueError, match='sha256'):
        theme_store.read_asset(paths, 'custom-theme', 'tokens.css')


@pytest.mark.parametrize('damage', ['writable', 'symlink', 'hardlink', 'fifo'])
def test_shared_lock_rejects_untrusted_file(paths, installed, tmp_path, damage):
    lock = paths.root / 'ui/.themes.lock'
    if damage == 'writable':
        lock.chmod(0o666)
    elif damage == 'hardlink':
        os.link(lock, tmp_path / 'lock-copy')
    else:
        lock.unlink()
        if damage == 'symlink':
            lock.symlink_to(installed / 'tokens.css')
        else:
            os.mkfifo(lock)
    with pytest.raises((ValueError, OSError)):
        theme_store.listing(paths)


@pytest.mark.skipif(not hasattr(socket, 'SO_PEERCRED'), reason='Linux host API')
def test_plugin_frontend_theme_over_socket(system, paths, installed, readonly_store, monkeypatch, sock_path):
    from boxmunge.api.app_worker import AppWorkerApiApp, AppWorkerService
    from tests.api.unix_http import call, serving, UnixHTTPConnection
    invoker, _, session = observe_only(system, paths)
    ready_box(paths, monkeypatch)
    monkeypatch.setattr('boxmunge.api.app_worker._peer_credentials', lambda _: (1, S + 62000, 1))
    host = AppWorkerApiApp(invoker, AppWorkerService(invoker, None, 1000))
    front_path = sock_path.with_name('front.sock')
    with serving(host, sock_path), serving(Frontend(Client(sock_path)), front_path):
        params = {'theme': 'custom-theme', 'mode': 'dark'}
        status, reply = call(front_path, 'POST', '/v1/actions/appearance.set', {
            'params': params, 'session_proof': make_proof(shared.KEY, session, 'dashboard')})
        assert status == 200 and reply['data'] == params
        assert call(front_path, 'GET', '/v1/appearance')[1]['data'] == params
        connection = UnixHTTPConnection(front_path)
        try:
            connection.request('GET', '/v1/themes/custom-theme/tokens.css')
            response = connection.getresponse()
            assert response.status == 200 and response.getheader('Content-Type') == 'text/css'
            assert response.read() == (installed / 'tokens.css').read_bytes()
        finally:
            connection.close()
