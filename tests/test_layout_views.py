# SPDX-License-Identifier: Apache-2.0
"""Views: any unscoped stored layout. Templates: shipped layouts, or layouts with a project scope."""
import json

import pytest

from tests.test_layout_store import document, record, request, revision, storage  # noqa: F401


def scoped(identifier='ops'):
    layout = document(identifier)
    layout['scope'] = 'project'
    layout['panels'][0]['source'] = {'box': 'project.get', 'project': '@scope'}
    return layout


@pytest.fixture
def shelf(storage):  # noqa: F811
    (storage.repo / 'ops.json').write_text(json.dumps(scoped()))
    return storage


def test_kind_follows_shipping_scope_and_storage(shelf):
    assert record(shelf, 'shop')['kind'] == 'template' and record(shelf, 'ops')['kind'] == 'template'
    shelf.save('shop', {**document(), 'title': 'Mine'}, record(shelf, 'shop')['revision'])
    assert record(shelf, 'shop')['kind'] == 'view'
    shelf.save('mine', document('mine'), None)
    assert record(shelf, 'mine')['kind'] == 'view'
    shelf.overrides.joinpath('broken.json').write_text('{ bad')
    assert record(shelf, 'broken')['kind'] == 'view' and 'screen' not in record(shelf, 'broken')
    # A stored scoped layout (an old customised template) stays a template.
    shelf.overrides.joinpath('ops.json').write_text(json.dumps({**scoped(), 'title': 'Custom'}))
    assert record(shelf, 'ops')['kind'] == 'template'


def test_screen_verdicts_come_from_the_enforcing_code(shelf):
    layout = document('mine')
    base = layout['panels'][0]
    layout['panels'] = [
        {**base, 'id': 'ok', 'at': {'x': 0, 'y': 0, 'w': 2, 'h': 1}},
        {**base, 'id': 'shield', 'source': {'box': 'shield.get'}, 'at': {'x': 2, 'y': 0, 'w': 2, 'h': 1}},
        {**base, 'id': 'apps', 'type': 'app-panels', 'at': {'x': 4, 'y': 0, 'w': 2, 'h': 1}},
        {**base, 'id': 'donut', 'type': 'donut', 'source': {'box': 'usage.get'}, 'params': {'window': '7d'},
         'at': {'x': 6, 'y': 0, 'w': 2, 'h': 1}},
        {'id': 'act', 'type': 'action', 'title': 'Pause', 'action': 'project.pause', 'at': {'x': 8, 'y': 0, 'w': 2, 'h': 1}},
    ]
    del layout['panels'][1]['show']
    shelf.save('mine', layout, None)
    verdicts = record(shelf, 'mine')['screen']
    assert verdicts['ok'] == verdicts['donut'] == verdicts['act'] == {'shown': True}
    assert verdicts['shield']['shown'] is False and 'status screen' in verdicts['shield']['reason']
    assert verdicts['apps'] == {'shown': False, 'reason': 'This panel type is not shown on a status screen.'}


@pytest.mark.parametrize('edit', [
    lambda layout: layout.update(scope='project'),
    lambda layout: layout['panels'][0].update(source={'box': 'project.get', 'project': '@scope'}),
    lambda layout: layout['panels'][0].update(source={'app': '@scope', 'data': 'summary'}),
    lambda layout: layout['panels'][0].update(source=None, action={'app': '@scope', 'name': 'go'}),
])
def test_a_view_save_refuses_scope(shelf, edit):
    from plugins.layout_store import StoreError
    layout = document('mine')
    edit(layout)
    if layout['panels'][0].get('source') is None:
        del layout['panels'][0]['source']
    with pytest.raises(StoreError) as error:
        shelf.save('mine', layout, None)
    assert error.value.status == 422 and 'view' in error.value.error['reasons'][0]
    assert not (shelf.overrides / 'mine.json').exists()


def test_saving_a_template_is_refused_even_by_merge(shelf):
    from plugins.layout_store import StoreError
    shelf.overrides.mkdir(exist_ok=True)
    (shelf.overrides / 'ops.json').write_text(json.dumps(scoped()))
    for merge in (False, True):
        with pytest.raises(StoreError, match='cannot be saved'):
            shelf.save('ops', {**scoped(), 'title': 'Changed'}, record(shelf, 'ops')['revision'], merge=merge)


def test_first_edit_of_an_unscoped_shipped_layout_creates_the_view(shelf):
    shelf.save('shop', {**document(), 'title': 'Edited'}, record(shelf, 'shop')['revision'])
    assert record(shelf, 'shop')['kind'] == 'view'


def test_duplicate_a_template_binds_the_project(shelf):
    result = shelf.duplicate('ops', 'shop-ops', 'Shop ops', 'shop')
    copy = json.loads(shelf.download('shop-ops'))
    assert 'scope' not in copy and copy['panels'][0]['source'] == {'box': 'project.get', 'project': 'shop'}
    assert record(shelf, 'shop-ops')['kind'] == 'view' and result['id'] == 'shop-ops'
    assert json.loads(shelf.download('ops'))['scope'] == 'project'


def test_duplicate_project_rules(shelf):
    from plugins.layout_store import StoreError
    for args in (('ops', 'x1', 'X'), ('shop', 'x2', 'X', 'shop'), ('ops', 'x3', 'X', '@scope'), ('ops', 'x4', 'X', 'Bad Name')):
        with pytest.raises(StoreError) as error:
            shelf.duplicate(*args)
        assert error.value.status == 400
    assert shelf.duplicate('shop', 'x5', 'X')['id'] == 'x5'
    assert not any((shelf.overrides / f'x{n}.json').exists() for n in (1, 2, 3, 4))


def test_route_duplicate_takes_project_and_fields_stay_closed(shelf):
    base = {'new_id': 'shop-ops', 'title': 'Shop ops'}
    status, _, _, _ = request(shelf, 'POST', '/api/layouts/ops/duplicate', base)
    assert status == 400
    status, _, raw, _ = request(shelf, 'POST', '/api/layouts/ops/duplicate', {**base, 'project': 'shop'})
    assert status == 200 and json.loads(raw)['data']['id'] == 'shop-ops'
    status, _, _, _ = request(shelf, 'POST', '/api/layouts/shop/duplicate', {**base, 'new_id': 'other', 'extra': 1})
    assert status == 400


def test_the_cap_error_and_gone_message_say_views(storage):  # noqa: F811
    from plugins.layout_store import GONE_MESSAGE, StoreError
    for index in range(64):
        storage.save(f'local-{index}', document(f'local-{index}'), None)
    with pytest.raises(StoreError, match='64 views'):
        storage.save('extra', document('extra'), None)
    assert 'view' in GONE_MESSAGE


def test_the_list_route_carries_kind_and_screen(shelf):
    status, _, raw, _ = request(shelf, 'GET', '/api/layouts')
    items = {item['id']: item for item in json.loads(raw)['data']['layouts']}
    assert items['ops']['kind'] == 'template' and items['shop']['screen'] == {'orders': {'shown': True}}
    assert revision(shelf.download('shop')) == items['shop']['revision']


@pytest.mark.parametrize('params', [5, 'x'])
def test_non_object_params_cannot_be_saved_nor_break_the_list(shelf, params):
    from plugins.layout_store import StoreError
    layout = document('mine')
    layout['panels'][0]['params'] = params
    with pytest.raises(StoreError):
        shelf.save('mine', layout, None)
    # A damaged file written outside the editor is rejected by the loader, and the list still answers.
    shelf.overrides.mkdir(exist_ok=True)
    (shelf.overrides / 'mine.json').write_text(json.dumps(layout))
    assert record(shelf, 'mine')['document'] is None and record(shelf, 'shop')['screen']


def test_a_failing_verdict_marks_only_that_panel_and_is_logged(shelf, monkeypatch, caplog):
    from plugins import wall_views
    real = wall_views.screen_verdict
    def flaky(panel):
        if panel['id'] == 'orders':
            raise RuntimeError('/secret/path boom')
        return real(panel)
    monkeypatch.setattr(wall_views, 'screen_verdict', flaky)
    verdict = record(shelf, 'shop')['screen']['orders']
    assert verdict == {'shown': False, 'reason': 'This panel could not be checked for status screens.'}
    assert 'secret' not in json.dumps(verdict) and 'boom' in caplog.text
    assert record(shelf, 'ops')['screen']['orders'] == verdict


def test_scope_in_params_is_refused_on_a_view_and_bound_on_duplicate(shelf):
    from plugins.layout_store import StoreError
    layout = document('mine')
    layout['panels'][0]['params'] = {'project': '@scope', 'deep': ['@scope']}
    with pytest.raises(StoreError) as error:
        shelf.save('mine', layout, None)
    assert error.value.status == 422
    template = scoped('ops2')
    template['panels'][0]['params'] = {'project': '@scope', 'deep': {'p': ['@scope']}}
    (shelf.repo / 'ops2.json').write_text(json.dumps(template))
    shelf.duplicate('ops2', 'bound', 'Bound', 'shop')
    assert json.loads(shelf.download('bound'))['panels'][0]['params'] == {'project': 'shop', 'deep': {'p': ['shop']}}


def test_merge_cannot_strip_scope_from_a_stored_template(shelf):
    from plugins.layout_store import StoreError, merge_owned
    stored = scoped()
    edited = {k: v for k, v in stored.items() if k != 'scope'}
    assert merge_owned(stored, edited)['scope'] == 'project'
    shelf.overrides.mkdir(exist_ok=True)
    (shelf.overrides / 'ops.json').write_text(json.dumps(stored))
    with pytest.raises(StoreError):
        shelf.save('ops', edited, record(shelf, 'ops')['revision'], merge=True)
