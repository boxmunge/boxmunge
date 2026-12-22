# SPDX-License-Identifier: Apache-2.0
"""Plugin-local editing preserves documents and uses bounded same-origin routes."""
import copy
import hashlib
import io
import json
import os
import random
import stat
import subprocess
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email.message import Message
from types import SimpleNamespace

import pytest

from plugins import dev_server as dev


def document(identifier='shop'):
    return {'format': 'boxmunge.layout/1', 'id': identifier, 'title': 'Shop',
            'grid': {'columns': 12, 'density': 'regular'}, 'ext': {'vendor': [True, None, 3]},
            'panels': [{'id': 'orders', 'type': 'stat', 'title': 'Orders',
                        'at': {'x': 0, 'y': 0, 'w': 4, 'h': 1},
                        'source': {'box': 'health.get'}, 'show': 'orders',
                        'format': 'number', 'live': 'app.shop.changed', 'ext': {'keep': 'yes'}}]}


def revision(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


@pytest.fixture
def storage(tmp_path):
    from plugins.layout_store import LayoutStore
    assets, overrides = tmp_path / 'assets', tmp_path / 'overrides'
    (assets / 'layouts').mkdir(parents=True)
    (assets / 'layouts/shop.json').write_text(json.dumps(document(), indent=4) + '\n')
    return LayoutStore(assets, overrides)


def record(storage, identifier='shop'):
    return next(item for item in storage.list()['layouts'] if item['id'] == identifier)


def test_polish_damaged_layout_has_owner_remedy_without_parser_details(storage):
    storage.overrides.mkdir()
    (storage.overrides / 'shop.json').write_text('{ bad json')
    error = record(storage)['error']
    assert 'Download' in error and 'Revert' in error and 'Delete' not in error
    assert 'Expecting' not in error and 'char ' not in error


def test_damaged_local_layout_offers_delete_without_revert(storage):
    storage.overrides.mkdir()
    (storage.overrides / 'broken.json').write_text('{ bad json')
    error = record(storage, 'broken')['error']
    assert 'Download' in error and 'Delete' in error and 'Revert' not in error


def test_damaged_shipped_layout_needs_the_box_owner(storage):
    (storage.repo / 'shop.json').write_text('{ bad json')
    error = record(storage)['error']
    assert 'box owner' in error and 'restore' in error
    assert 'Revert' not in error and 'Delete' not in error


def test_polish_revert_refuses_when_already_shipped(storage):
    from plugins.layout_store import StoreError
    with pytest.raises(StoreError, match='Already.*shipped') as error:
        storage.revert('shop', record(storage)['revision'])
    assert error.value.status == 409


def test_polish_overlap_names_both_panels(storage):
    from plugins.dashboard_layouts import validate_layout
    layout = document()
    layout['panels'].append({**copy.deepcopy(layout['panels'][0]), 'id': 'other', 'title': 'Other'})
    with pytest.raises(ValueError, match='Orders.*Other.*overlap'):
        validate_layout(layout)


def test_polish_overlapping_file_stays_editable_and_can_be_repaired(storage):
    layout = document()
    layout['panels'].append({**copy.deepcopy(layout['panels'][0]), 'id': 'other', 'title': 'Other'})
    storage.overrides.mkdir()
    path = storage.overrides / 'shop.json'
    original = json.dumps(layout).encode()
    path.write_bytes(original)
    loaded = record(storage)
    assert loaded['document'] == layout and loaded['error'] is None
    assert 'Orders' in loaded['warnings'][0] and 'Other' in loaded['warnings'][0]
    assert path.read_bytes() == original
    layout['panels'][1]['at']['x'] = 4
    storage.save('shop', layout, loaded['revision'], merge=True)
    assert not record(storage).get('warnings')


def test_list_preserves_loader_fields_and_hashes_exact_effective_bytes(storage):
    item = record(storage)
    assert item == {'id': 'shop', 'override': False, 'document': document(), 'error': None,
                    'status': 'repo', 'differs': False,
                    'kind': 'template', 'screen': {'orders': {'shown': True}},
                        'revision': revision(storage.download('shop'))}
    storage.overrides.mkdir()
    raw = storage.download('shop')
    (storage.overrides / 'shop.json').write_bytes(raw)
    assert record(storage)['status'] == 'override'
    assert record(storage)['differs'] is False
    (storage.overrides / 'shop.json').write_bytes(raw + b' ')
    assert record(storage)['differs'] is True
    assert record(storage)['revision'] == revision(raw + b' ')
    (storage.overrides / 'local.json').write_text(json.dumps(document('local')))
    assert record(storage, 'local')['status'] == 'local-only'
    assert record(storage, 'local')['differs'] is False


def test_save_conflict_and_client_document_preserved(storage):
    from plugins.layout_store import StoreError
    before = record(storage)['revision']
    edited = document()
    edited['title'] = 'Edited'
    edited['ext'] = {'entirely': 'client owned on plain save'}
    result = storage.save('shop', edited, before)
    raw = storage.download('shop')
    assert result == {'revision': revision(raw)}
    assert json.loads(raw) == edited
    assert stat.S_IMODE((storage.overrides / 'shop.json').stat().st_mode) & ~0o644 == 0
    with pytest.raises(StoreError) as error:
        storage.save('shop', document(), before)
    assert error.value.status == 409
    assert error.value.error['revision'] == result['revision']
    assert storage.download('shop') == raw


@pytest.mark.parametrize('change', [
    lambda value: value.update(id='different'),
    lambda value: value.update(title='<script>'),
    lambda value: value['panels'][0]['at'].update(w=13),
    lambda value: value.update(grid=None),
    lambda value: value['panels'][0].update(type=[]),
    lambda value: value['panels'][0].update(ext={'bad': float('nan')}),
])
def test_invalid_layout_has_422_reasons_and_does_not_write(storage, change):
    from plugins.layout_store import StoreError
    edited = document()
    change(edited)
    with pytest.raises(StoreError) as error:
        storage.save('shop', edited, record(storage)['revision'])
    assert error.value.status == 422
    assert error.value.error['reasons'] and all(isinstance(reason, str) for reason in error.value.error['reasons'])
    assert not storage.overrides.exists()


def test_size_limit_is_encoded_bytes(storage):
    from plugins.layout_store import StoreError
    edited = document('local')
    edited['ext'] = {'chunks': ['é' * 7000] * 18}
    storage.save('local', edited, None)
    assert json.loads(storage.download('local')) == edited
    edited['ext']['chunks'].append('é' * 7000)
    with pytest.raises(StoreError) as error:
        storage.save('local', edited, record(storage, 'local')['revision'])
    assert error.value.status == 413
    assert json.loads(storage.download('local'))['ext']['chunks'] == ['é' * 7000] * 18


def test_exact_file_size_boundary(storage):
    from plugins.layout_store import StoreError
    edited = document('local')
    edited['ext'] = {'chunks': ['x' * 16000] * 16, 'padding': ''}
    raw = (json.dumps(edited, ensure_ascii=False, separators=(',', ':')) + '\n').encode()
    edited['ext']['padding'] = 'x' * (256 * 1024 - len(raw))
    storage.save('local', edited, None)
    assert len(storage.download('local')) == 256 * 1024
    edited['ext']['padding'] += 'x'
    with pytest.raises(StoreError) as error:
        storage.save('local', edited, record(storage, 'local')['revision'])
    assert error.value.status == 413


def test_override_count_cap_allows_replacement_and_revert(storage):
    from plugins.layout_store import StoreError
    for index in range(64):
        storage.save(f'local-{index}', document(f'local-{index}'), None)
    with pytest.raises(StoreError) as error:
        storage.duplicate('shop', 'extra', 'Extra')
    assert error.value.status == 413
    with pytest.raises(StoreError) as error:
        storage.save('extra', document('extra'), None)
    assert error.value.status == 413
    storage.save('local-0', document('local-0'), record(storage, 'local-0')['revision'])
    storage.revert('local-0', record(storage, 'local-0')['revision'])
    storage.duplicate('shop', 'extra', 'Extra')
    assert len(list(storage.overrides.glob('*.json'))) == 64


def test_atomic_failure_before_rename_leaves_old_file_and_cleans_temp(storage, monkeypatch):
    from plugins import layout_store
    storage.save('shop', document(), record(storage)['revision'])
    raw = storage.download('shop')
    def fail(*args, **kwargs):
        raise OSError('simulated rename failure')
    monkeypatch.setattr(layout_store.os, 'replace', fail)
    edited = document()
    edited['title'] = 'Changed'
    with pytest.raises(OSError, match='simulated rename failure'):
        storage.save('shop', edited, revision(raw))
    assert storage.download('shop') == raw
    assert [path.name for path in storage.overrides.iterdir()] == ['shop.json']


def test_write_fsyncs_file_before_replace_and_directory_after(storage, monkeypatch):
    from plugins import layout_store
    calls = []
    sync, replace = os.fsync, os.replace
    def fsync(fd):
        calls.append('directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file')
        return sync(fd)
    def rename(*args, **kwargs):
        calls.append('replace')
        return replace(*args, **kwargs)
    monkeypatch.setattr(layout_store.os, 'fsync', fsync)
    monkeypatch.setattr(layout_store.os, 'replace', rename)
    storage.save('shop', document(), record(storage)['revision'])
    assert calls[-3:] == ['file', 'replace', 'directory']
    calls.clear()
    storage.revert('shop', record(storage)['revision'])
    assert calls == ['directory']


def test_concurrent_store_instances_have_one_winner(storage):
    from plugins.layout_store import LayoutStore, StoreError
    base = record(storage)['revision']
    start = threading.Barrier(8)
    def save(index):
        other = LayoutStore(storage.assets, storage.overrides)
        edited = document()
        edited['title'] = f'Writer {index}'
        start.wait(timeout=5)
        try:
            return other.save('shop', edited, base)
        except StoreError as error:
            assert error.status == 409
            return error.status
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(save, range(8)))
    assert sum(isinstance(result, dict) for result in results) == 1
    assert results.count(409) == 7
    assert record(storage)['revision'] == next(result['revision'] for result in results if isinstance(result, dict))


def test_duplicate_copies_effective_layout_and_refuses_existing_ids(storage):
    from plugins.layout_store import StoreError
    result = storage.duplicate('shop', 'copy', 'Copy')
    assert result == {'id': 'copy', 'revision': record(storage, 'copy')['revision']}
    assert json.loads(storage.download('copy')) == {**document(), 'id': 'copy', 'title': 'Copy'}
    edited = document()
    edited['ext'] = {'edited': True}
    storage.save('shop', edited, record(storage)['revision'])
    storage.duplicate('shop', 'another', 'Another')
    assert json.loads(storage.download('another'))['ext'] == {'edited': True}
    for identifier in ('shop', 'copy'):
        with pytest.raises(StoreError) as error:
            storage.duplicate('shop', identifier, 'Duplicate')
        assert error.value.status == 409


def test_revert_both_kinds_and_stale_revert(storage):
    from plugins.layout_store import StoreError
    shipped = storage.download('shop')
    storage.save('shop', {**document(), 'title': 'Override'}, revision(shipped))
    with pytest.raises(StoreError) as error:
        storage.revert('shop', revision(shipped))
    assert error.value.status == 409
    assert storage.revert('shop', record(storage)['revision']) == {'revision': revision(shipped)}
    assert storage.download('shop') == shipped
    assert record(storage)['status'] == 'repo'
    storage.duplicate('shop', 'local', 'Local')
    assert storage.revert('local', record(storage, 'local')['revision']) == {'revision': None}
    assert not (storage.overrides / 'local.json').exists()
    with pytest.raises(StoreError, match='nothing to revert'):
        storage.revert('shop', revision(shipped))


def test_invalid_stored_json_remains_visible_and_can_be_repaired_or_reverted(storage):
    storage.overrides.mkdir()
    raw = b'{broken json'
    (storage.overrides / 'shop.json').write_bytes(raw)
    item = record(storage)
    assert item['error'] and item['document'] is None
    assert item['revision'] == revision(raw)
    assert storage.download('shop') == raw
    storage.save('shop', document(), item['revision'])
    assert record(storage)['error'] is None
    (storage.overrides / 'shop.json').write_bytes(raw)
    storage.revert('shop', revision(raw))
    assert record(storage)['status'] == 'repo'


@pytest.mark.parametrize('kind', ['oversize', 'symlink', 'hardlink', 'fifo'])
def test_revert_removes_unreadable_override_without_touching_other_links(storage, tmp_path, kind):
    from plugins.layout_store import MAX_FILE
    shipped = storage.download('shop')
    storage.overrides.mkdir()
    override = storage.overrides / 'shop.json'
    outside = tmp_path / 'outside.json'
    outside.write_bytes(b'Keep these bytes.')
    if kind == 'oversize':
        override.write_bytes(b'x' * (MAX_FILE + 1))
    elif kind == 'symlink':
        override.symlink_to(outside)
    elif kind == 'hardlink':
        os.link(outside, override)
    else:
        os.mkfifo(override)
    assert storage.revert('shop', None) == {'revision': revision(shipped)}
    assert not os.path.lexists(override)
    assert outside.read_bytes() == b'Keep these bytes.'
    assert storage.download('shop') == shipped
    assert record(storage)['status'] == 'repo'


def test_revert_refuses_directory_with_clear_message(storage):
    from plugins.layout_store import StoreError
    override = storage.overrides / 'shop.json'
    override.mkdir(parents=True)
    child = override / 'keep'
    child.write_bytes(b'Keep this tree.')
    with pytest.raises(StoreError, match='directory') as error:
        storage.revert('shop', None)
    assert error.value.status == 400
    assert child.read_bytes() == b'Keep this tree.'


@pytest.mark.parametrize('identifier', ['../escape', 'shop.json', 'bad/id', '', 'UPPER', 'x\r\nHeader'])
def test_ids_cannot_escape_the_store(storage, identifier):
    from plugins.layout_store import StoreError
    for operation in (lambda: storage.save(identifier, document(), None),
                      lambda: storage.download(identifier),
                      lambda: storage.revert(identifier, None),
                      lambda: storage.duplicate('shop', identifier, 'Copy')):
        with pytest.raises(StoreError) as error:
            operation()
        assert error.value.status == 400


def test_links_are_not_followed(storage, tmp_path):
    storage.overrides.mkdir()
    outside = tmp_path / 'outside'
    outside.write_text(json.dumps(document()))
    (storage.overrides / 'shop.json').symlink_to(outside)
    assert record(storage)['error'] and record(storage)['revision'] is None
    with pytest.raises(OSError):
        storage.download('shop')
    assert outside.read_text() == json.dumps(document())


class Lanes:
    def __init__(self):
        self.used = []
    @contextmanager
    def lane(self, name):
        self.used.append(name)
        yield


def request(storage, method, target, body=None, headers=None, *, production=False, raw=None):
    handler = object.__new__(dev.Handler)
    handler.close_connection = False
    handler.server = SimpleNamespace(assets=storage.assets, layout_overrides=storage.overrides,
        host='dashboard.example', origin='https://dashboard.example', budget=Lanes(),
        production=production, fixture_controls=False)
    handler.path, handler.command = target, method
    handler.headers = Message()
    raw = json.dumps(body, ensure_ascii=False).encode() if raw is None and body is not None else raw or b''
    defaults = {'Host': 'dashboard.example', 'Sec-Fetch-Site': 'same-origin'}
    if method != 'GET':
        defaults.update({'Origin': 'https://dashboard.example', 'Content-Type': 'application/json',
                         'Content-Length': str(len(raw))})
    defaults.update(headers or {})
    for name, values in defaults.items():
        for value in values if isinstance(values, list) else [values]:
            if value is not None:
                handler.headers[name] = value
    handler.rfile, handler.wfile = io.BytesIO(raw), io.BytesIO()
    statuses, response_headers = [], {}
    handler.send_response = statuses.append
    handler.send_header = response_headers.__setitem__
    handler.end_headers = lambda: None
    getattr(handler, 'do_' + method)()
    assert len(statuses) == 1
    return statuses[0], response_headers, handler.wfile.getvalue(), handler.server.budget.used


def mutation(storage, method):
    base = record(storage)['revision']
    if method == 'PUT':
        return '/api/layouts/shop', {'layout': {**document(), 'title': 'Saved'}, 'base_revision': base}
    if method == 'DELETE':
        return '/api/layouts/shop', {'base_revision': base}
    return '/api/layouts/shop/duplicate', {'new_id': 'copy', 'title': 'Copy'}


@pytest.mark.parametrize('production', [False, True])
def test_route_contract_lanes_download_and_errors(storage, production):
    status, _, raw, lanes = request(storage, 'GET', '/api/layouts', production=production)
    assert status == 200 and lanes == ['read']
    assert json.loads(raw) == {'ok': True, 'data': storage.list()}
    for method in ('PUT', 'POST', 'DELETE'):
        target, body = mutation(storage, method)
        status, _, raw, lanes = request(storage, method, target, body, production=production)
        assert status == 200 and lanes == ['control'], raw
        assert json.loads(raw)['ok'] is True
        expected = (record(storage, 'copy') if method == 'POST' else record(storage))['revision']
        assert json.loads(raw)['data']['revision'] == expected
    status, headers, raw, lanes = request(storage, 'GET', '/api/layouts/copy/download')
    assert status == 200 and lanes == ['read']
    assert headers['Content-Disposition'] == 'attachment; filename="copy.json"'
    assert headers['Content-Type'] == 'application/json'
    assert headers['Cache-Control'] == 'no-store' and headers['X-Content-Type-Options'] == 'nosniff'
    assert raw == storage.download('copy')
    assert request(storage, 'GET', '/api/layouts/missing/download')[0] == 404
    status, _, raw, _ = request(storage, 'PUT', '/api/layouts/shop', {'layout': {}, 'base_revision': record(storage)['revision']})
    assert status == 422 and json.loads(raw)['error']['reasons']
    status, _, raw, _ = request(storage, 'DELETE', '/api/layouts/shop', {'base_revision': 'sha256:' + '0' * 64})
    assert status == 409 and json.loads(raw)['error']['revision'] == record(storage)['revision']


@pytest.mark.parametrize('method', ['PUT', 'POST', 'DELETE'])
@pytest.mark.parametrize('headers,expected', [
    ({'Host': 'evil.example'}, 403), ({'Host': None}, 403),
    ({'Host': ['dashboard.example', 'dashboard.example']}, 403),
    ({'Origin': None}, 403), ({'Origin': 'https://evil.example'}, 403),
    ({'Origin': ['https://dashboard.example', 'https://dashboard.example']}, 403),
    ({'Sec-Fetch-Site': 'same-site'}, 403), ({'Sec-Fetch-Site': 'cross-site'}, 403),
    ({'Content-Type': None}, 400), ({'Content-Type': 'text/plain'}, 400),
    ({'Content-Type': 'application/json; charset=utf-8'}, 400),
    ({'Content-Type': ['application/json', 'application/json']}, 400),
    ({'Content-Length': None}, 400), ({'Content-Length': '-1'}, 400),
    ({'Content-Length': ['2', '2']}, 400), ({'Content-Length': '9999999'}, 400),
    ({'Transfer-Encoding': 'chunked'}, 400), ({'Content-Length': '0'}, 400),
    ({'Content-Length': '65536'}, 400),
])
def test_mutation_admission_refusals(storage, method, headers, expected):
    target, body = mutation(storage, method)
    status, _, raw, lanes = request(storage, method, target, body, headers)
    assert status == expected, raw
    assert json.loads(raw)['ok'] is False and json.loads(raw)['error']['message']
    assert lanes == []
    assert not storage.overrides.exists()


@pytest.mark.parametrize('site', ['same-site', 'cross-site'])
def test_download_has_no_document_navigation_exception(storage, site):
    status, _, _, lanes = request(storage, 'GET', '/api/layouts/shop/download', headers={
        'Sec-Fetch-Site': site, 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document'})
    assert status == 403 and lanes == []


@pytest.mark.parametrize('raw', [b'[]', b'{', b'{"layout":{},"layout":{}}', b'{"layout":NaN}', b'\xff'])
def test_bad_json_is_a_bounded_json_error(storage, raw):
    status, _, response, _ = request(storage, 'PUT', '/api/layouts/shop', raw=raw)
    assert status == 400 and json.loads(response)['ok'] is False


@pytest.mark.parametrize('method,body', [
    ('PUT', {'layout': document()}),
    ('PUT', {'layout': document(), 'base_revision': None, 'extra': 1}),
    ('PUT', {'layout': document(), 'base_revision': 'wrong'}),
    ('PUT', {'layout': document(), 'base_revision': None, 'merge': 'true'}),
    ('POST', {'new_id': 'copy'}),
    ('POST', {'new_id': '../escape', 'title': 'Copy'}),
    ('DELETE', {}),
    ('DELETE', {'base_revision': None, 'extra': 1}),
])
def test_route_fields_refuse_missing_extra_and_wrong_types(storage, method, body):
    target = '/api/layouts/shop/duplicate' if method == 'POST' else '/api/layouts/shop'
    status, _, raw, lanes = request(storage, method, target, body)
    assert status == 400 and json.loads(raw)['error']['message']
    assert lanes == [] and not storage.overrides.exists()


def test_large_valid_save_request_reaches_file_limit_and_does_not_use_old_post_cap(storage):
    edited = document()
    edited['ext'] = {'chunks': ['é' * 7000] * 18}
    status, _, raw, lanes = request(storage, 'PUT', '/api/layouts/shop', {
        'layout': edited, 'base_revision': record(storage)['revision']})
    assert status == 200 and lanes == ['control'], raw
    assert json.loads(storage.download('shop')) == edited


@pytest.mark.parametrize('method,target', [
    ('GET', '/api/layouts/shop'), ('POST', '/api/layouts/shop'),
    ('PUT', '/api/layouts/shop/download'), ('DELETE', '/api/layouts/shop/duplicate'),
])
def test_wrong_methods_are_refused_without_writing(storage, method, target):
    status, _, raw, lanes = request(storage, method, target, {})
    assert status == 405 and json.loads(raw)['error']['message']
    assert lanes == [] and not storage.overrides.exists()


@pytest.mark.parametrize('method', ['GET', 'PUT', 'POST', 'DELETE'])
def test_layout_routes_refuse_query_fields(storage, method):
    target, body = ('/api/layouts/shop/download', None) if method == 'GET' else mutation(storage, method)
    status, _, _, lanes = request(storage, method, target + '?path=elsewhere', body)
    assert status == 400 and lanes == []


@pytest.mark.parametrize('method', ['PUT', 'POST', 'DELETE'])
@pytest.mark.parametrize('refusal', ['unknown', 'bad-id', 'query', 'method', 'origin'])
def test_early_mutation_refusals_close_without_reading_body(storage, monkeypatch, method, refusal):
    target, body = mutation(storage, method)
    headers, expected = {}, 404
    if refusal == 'unknown':
        target = '/api/layouts/shop/unknown'
    elif refusal == 'bad-id':
        target = '/api/layouts/UPPER'
    elif refusal == 'query':
        target += '?path=elsewhere'
        expected = 400
    elif refusal == 'method':
        target = '/api/layouts/shop/download'
        expected = 405
    else:
        headers = {'Origin': 'https://evil.example'}
        expected = 403
    send = dev.Handler._json
    def refused(handler, status, response):
        assert handler.close_connection is True
        assert handler.rfile.tell() == 0
        return send(handler, status, response)
    monkeypatch.setattr(dev.Handler, '_json', refused)
    status, _, raw, lanes = request(storage, method, target, body, headers)
    assert status == expected and json.loads(raw)['ok'] is False
    assert lanes == [] and not storage.overrides.exists()


@pytest.mark.parametrize('method', ['PUT', 'POST', 'DELETE'])
def test_capacity_and_io_errors_use_existing_error_envelope(storage, method, monkeypatch):
    from plugins.layout_store import LayoutStore
    def busy(*args, **kwargs):
        raise dev.Busy('Try again.')
    monkeypatch.setattr(Lanes, 'lane', busy)
    target, body = mutation(storage, method)
    status, _, raw, _ = request(storage, method, target, body)
    assert status == 503 and json.loads(raw) == {'ok': False, 'error': {'message': 'Try again.'}}
    monkeypatch.undo()
    def failed(*args, **kwargs):
        raise OSError('Cannot access layouts.')
    operation = {'PUT': 'save', 'POST': 'duplicate', 'DELETE': 'revert'}[method]
    monkeypatch.setattr(LayoutStore, operation, failed)
    status, _, raw, _ = request(storage, method, target, body)
    assert status == 502 and json.loads(raw) == {'ok': False, 'error': {'message': 'Cannot access layouts.'}}


def test_merge_owned_preserves_unknown_fields_order_and_supports_panel_membership():
    from plugins.layout_store import merge_owned
    stored = document()
    stored['unknown'] = {'root': True}
    stored['panels'][0]['unknown'] = {'panel': True}
    second = {**copy.deepcopy(stored['panels'][0]), 'id': 'second'}
    third = {**copy.deepcopy(second), 'id': 'removed'}
    stored['panels'] += [second, third]
    before = copy.deepcopy(stored)
    edited = copy.deepcopy(stored)
    edited['scope'] = 'project'
    edited['ext'] = {'overwrite': True}
    edited['panels'][0].update(title='New', action='project.pause', params={'project': 'shop'})
    edited['panels'][0].pop('source')
    edited['panels'][0].pop('show')
    edited['panels'][0]['ext'] = {'overwrite': True}
    edited['panels'][0]['unknown'] = 'overwrite'
    edited['panels'] = [edited['panels'][1], edited['panels'][0], {**document()['panels'][0], 'id': 'new'}]
    merged = merge_owned(stored, edited)
    assert merged['ext'] == stored['ext'] and merged['unknown'] == stored['unknown']
    assert 'scope' not in merged
    assert [panel['id'] for panel in merged['panels']] == ['orders', 'second', 'new']
    panel = merged['panels'][0]
    assert panel['title'] == 'New' and panel['action'] == 'project.pause'
    assert panel['params'] == {'project': 'shop'} and 'source' not in panel and 'show' not in panel
    assert panel['ext'] == stored['panels'][0]['ext'] and panel['unknown'] == stored['panels'][0]['unknown']
    assert stored == before


def test_random_ext_round_trip_through_merge_route(storage):
    rng = random.Random(131)
    def tree(depth=0):
        choices = [None, True, False, rng.randint(-10000, 10000), rng.random(), 'plain é text']
        if depth < 4:
            choices += [[tree(depth + 1) for _ in range(rng.randrange(4))],
                        {f'field_{index}': tree(depth + 1) for index in range(rng.randrange(4))}]
        return rng.choice(choices)
    for index in range(60):
        original = document()
        original['ext'] = {'random': tree()}
        original['panels'][0]['ext'] = {'random': tree()}
        storage.save('shop', original, record(storage)['revision'])
        edited = copy.deepcopy(original)
        edited['title'] = f'Edited {index}'
        edited['panels'][0]['at']['x'] = index % 4
        edited['ext'] = {}
        edited['panels'][0]['ext'] = {}
        status, _, raw, _ = request(storage, 'PUT', '/api/layouts/shop', {
            'layout': edited, 'base_revision': record(storage)['revision'], 'merge': True})
        assert status == 200, raw
        loaded = json.loads(storage.download('shop'))
        assert loaded['ext'] == original['ext']
        assert loaded['panels'][0]['ext'] == original['panels'][0]['ext']
        assert loaded['title'] == edited['title'] and loaded['panels'][0]['at'] == edited['panels'][0]['at']


@pytest.mark.parametrize('new_panel', [False, True])
def test_merge_route_stores_chart_options(storage, new_panel):
    edited = document()
    panel = copy.deepcopy(edited['panels'][0])
    if new_panel:
        panel['id'] = 'chart'
        panel['at']['y'] = 2
        edited['panels'].append(panel)
    panel.update(type='chart', kind='bar', y='auto')
    if not new_panel:
        edited['panels'][0] = panel
    status, _, raw, _ = request(storage, 'PUT', '/api/layouts/shop', {
        'layout': edited, 'base_revision': record(storage)['revision'], 'merge': True})
    assert status == 200, raw
    saved = json.loads(storage.download('shop'))['panels'][-1]
    assert saved['kind'] == 'bar' and saved['y'] == 'auto'


def test_merge_clearing_chart_options_removes_them(storage):
    original = document()
    original['panels'][0].update(type='chart', kind='area', y='auto')
    storage.save('shop', original, record(storage)['revision'])
    edited = copy.deepcopy(original)
    del edited['panels'][0]['kind']
    del edited['panels'][0]['y']
    status, _, raw, _ = request(storage, 'PUT', '/api/layouts/shop', {
        'layout': edited, 'base_revision': record(storage)['revision'], 'merge': True})
    assert status == 200, raw
    saved = json.loads(storage.download('shop'))['panels'][0]
    assert 'kind' not in saved and 'y' not in saved


def test_owned_fields_follow_schema():
    from plugins import layout_store
    schema = json.loads((Path(dev.__file__).parent / 'dashboard-starter/layout.schema.json').read_text())
    root_owned, panel_owned = layout_store.owned_fields()
    assert set(panel_owned) == schema['properties']['panels']['items']['properties'].keys() - {'id', 'ext'}
    assert set(root_owned) == schema['properties'].keys() - {'format', 'id', 'scope', 'ext', 'panels'}


@pytest.mark.parametrize('schema', [None, {}, {'properties': {}},
    {'properties': {'panels': {'items': {'properties': {}}}}}])
def test_owned_fields_require_readable_schema_with_properties(monkeypatch, schema):
    from plugins import layout_store
    original = Path.read_text
    def read(path, *args, **kwargs):
        if path.name == 'layout.schema.json':
            if schema is None:
                raise OSError('Schema unavailable')
            return json.dumps(schema)
        return original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read)
    layout_store.owned_fields.cache_clear()
    try:
        with pytest.raises(layout_store.StoreError, match='layout schema') as error:
            layout_store.owned_fields()
        assert error.value.status == 500
    finally:
        layout_store.owned_fields.cache_clear()


def test_chart_editor_options_round_trip_to_store(storage):
    result = subprocess.run(['node', 'tests/starter_editor.cjs', '--chart-save'],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(next(line.removeprefix('CHART_SAVE ') for line in result.stdout.splitlines()
                              if line.startswith('CHART_SAVE ')))
    payload['base_revision'] = record(storage)['revision']
    status, _, raw, _ = request(storage, 'PUT', '/api/layouts/shop', payload)
    assert status == 200, raw
    panel = next(panel for panel in json.loads(storage.download('shop'))['panels'] if panel['type'] == 'chart')
    assert panel['kind'] == 'area' and panel['y'] == 'auto'


@pytest.mark.parametrize('method', ['PUT', 'POST', 'DELETE'])
def test_file_vanishing_mid_mutation_gives_plain_reload_message(storage, monkeypatch, method):
    from plugins.layout_store import LayoutStore
    target, body = mutation(storage, method)
    def vanished(*args, **kwargs):
        raise FileNotFoundError(2, 'No such file or directory', 'shop.json')
    for name in ('save', 'duplicate', 'revert'):
        monkeypatch.setattr(LayoutStore, name, vanished)
    status, _, raw, _ = request(storage, method, target, body)
    message = json.loads(raw)['error']['message']
    assert status == 409
    assert 'Errno' not in message and 'shop.json' not in message
    assert 'Reload and try again' in message


@pytest.mark.parametrize('override_directory', [False, True])
def test_already_shipped_route_has_distinct_error_code(storage, override_directory):
    if override_directory:
        storage.overrides.mkdir()
    status, _, raw, _ = request(storage, 'DELETE', '/api/layouts/shop', {'base_revision': record(storage)['revision']})
    error = json.loads(raw)['error']
    assert status == 409
    assert error['code'] == 'already_shipped'
    assert error['message'] == 'Already the shipped layout; nothing to revert.'
    status, _, raw, _ = request(storage, 'DELETE', '/api/layouts/shop', {'base_revision': 'sha256:' + '0' * 64})
    assert status == 409 and json.loads(raw)['error'].get('code') != 'already_shipped'


@pytest.mark.parametrize('kind, expected', [
    ('oversize', 'exceeds 256 KiB'),
    ('symlink', 'symbolic link'),
    ('hardlink', 'plain file with one link'),
])
@pytest.mark.parametrize('local', [False, True])
def test_list_preserves_specific_unreadable_layout_reason(storage, tmp_path, kind, expected, local):
    from plugins.layout_store import MAX_FILE
    storage.overrides.mkdir()
    identifier = 'broken' if local else 'shop'
    override = storage.overrides / (identifier + '.json')
    target = tmp_path / 'target'
    target.write_bytes(b'Keep this file.')
    if kind == 'oversize':
        override.write_bytes(b'x' * (MAX_FILE + 1))
    elif kind == 'symlink':
        override.symlink_to(target)
    else:
        os.link(target, override)
    item = record(storage, identifier)
    assert expected in item['error']
    assert 'Download is unavailable' in item['error']
    assert ('Delete' in item['error']) is local
    assert ('Revert' in item['error']) is not local
    assert item['revision'] is None and item['document'] is None
    assert target.read_bytes() == b'Keep this file.'
