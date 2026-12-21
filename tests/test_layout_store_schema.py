# SPDX-License-Identifier: Apache-2.0
"""Schema ownership is needed only for editor merge saves."""
import importlib.util
import json
from pathlib import Path
import shutil
import sys

import pytest

from tests import test_layout_store as helpers


@pytest.fixture(params=['missing-schema', 'badge-image'])
def without_schema(tmp_path, monkeypatch, request):
    source = Path(helpers.dev.__file__).parent
    modules = tmp_path / 'plugins'
    modules.mkdir()
    if request.param == 'badge-image':
        dockerfile = (source / 'badge/Dockerfile').read_text()
        for line in dockerfile.splitlines():
            if line.startswith('COPY ') and line.endswith('/app/plugins/'):
                for filename in line.split()[1:-1]:
                    shutil.copyfile(source.parent / filename, modules / Path(filename).name)
        shutil.copytree(source / 'badge', modules / 'badge')
        assets = modules / 'badge'
    else:
        for name in ('layout_store.py', 'dev_server.py'):
            shutil.copyfile(source / name, modules / name)
        assets = source / 'dashboard-starter'
    assert not (modules / 'dashboard-starter/layout.schema.json').exists()
    loaded = {}
    for name in ('layout_store', 'dev_server'):
        fullname = 'plugins.' + name
        spec = importlib.util.spec_from_file_location(fullname, modules / (name + '.py'))
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, fullname, module)
        spec.loader.exec_module(module)
        loaded[name] = module
    monkeypatch.setattr(helpers, 'dev', loaded['dev_server'])
    store = loaded['layout_store'].LayoutStore(assets, tmp_path / 'overrides')
    return loaded, store


def test_import_without_schema_and_get_layouts(without_schema):
    loaded, store = without_schema
    status, _, raw, lanes = helpers.request(store, 'GET', '/api/layouts')
    assert status == 200 and lanes == ['read']
    assert json.loads(raw) == {'ok': True, 'data': store.list()}
    assert loaded['layout_store'].owned_fields.cache_info().currsize == 0


def test_non_merge_routes_without_schema(without_schema):
    loaded, store = without_schema
    status, _, raw, _ = helpers.request(store, 'PUT', '/api/layouts/shop', {
        'layout': helpers.document(), 'base_revision': None})
    assert status == 200, raw
    base = json.loads(raw)['data']['revision']
    status, _, raw, _ = helpers.request(store, 'GET', '/api/layouts/shop/download')
    assert status == 200 and json.loads(raw) == helpers.document()
    status, _, raw, _ = helpers.request(store, 'POST', '/api/layouts/shop/duplicate', {
        'new_id': 'copy', 'title': 'Copy'})
    assert status == 200, raw
    status, _, raw, _ = helpers.request(store, 'DELETE', '/api/layouts/shop', {'base_revision': base})
    assert status == 200 and json.loads(raw)['data']['revision'] is None
    assert helpers.record(store, 'copy')['document']['title'] == 'Copy'
    assert loaded['layout_store'].owned_fields.cache_info().currsize == 0


def test_merge_without_schema_is_descriptive_500_and_does_not_write(without_schema):
    loaded, store = without_schema
    base = store.save('shop', helpers.document(), None)['revision']
    before = store.download('shop')
    status, _, raw, lanes = helpers.request(store, 'PUT', '/api/layouts/shop', {
        'layout': {**helpers.document(), 'title': 'Edited'}, 'base_revision': base, 'merge': True})
    assert status == 500 and lanes == ['control'], raw
    message = json.loads(raw)['error']['message']
    assert message.startswith('Cannot load editor ownership from layout schema ')
    assert str(Path(loaded['layout_store'].__file__).parent / 'dashboard-starter/layout.schema.json') in message
    assert store.download('shop') == before
    with pytest.raises(loaded['layout_store'].StoreError) as error:
        store.save('shop', helpers.document(), base, merge=True)
    assert error.value.status == 500 and str(error.value) == message


def test_owned_fields_loads_once_on_first_merge_and_caches(storage, monkeypatch):
    from plugins import layout_store
    original = Path.read_text
    reads = []
    def read(path, *args, **kwargs):
        if path.name == 'layout.schema.json':
            reads.append(path)
        return original(path, *args, **kwargs)
    layout_store.owned_fields.cache_clear()
    monkeypatch.setattr(Path, 'read_text', read)
    try:
        base = helpers.record(storage)['revision']
        base = storage.save('shop', helpers.document(), base)['revision']
        assert reads == []
        for _ in range(2):
            base = storage.save('shop', helpers.document(), base, merge=True)['revision']
        assert len(reads) == 1
        assert layout_store.owned_fields() is layout_store.owned_fields()
    finally:
        layout_store.owned_fields.cache_clear()


storage = helpers.storage
