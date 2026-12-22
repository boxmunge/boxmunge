# SPDX-License-Identifier: Apache-2.0
"""Status screen network limits, 365-day screens, and New link for more displays."""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.wall_networks import NetworkError, canonical, permits, stored
from boxmunge.api.webauthn import VerificationError
from boxmunge.state import StateError
from tests.api import test_plugin_authorization as shared
from tests.api import test_walls as feature

screens, screen_keys, system = feature.screens, feature.screen_keys, feature.system
HOST = 'ui.example.com'
HOME = ['81.187.83.0/24', '2001:db8:5::/48']
INSIDE, OUTSIDE = '81.187.83.20', '198.51.100.7'
DAY = 86400


def code_of(url):
    return parse_qs(urlsplit(url).query)['code'][0]


def walls(paths, now):
    from boxmunge.api.wall_sessions import WallSessions
    return WallSessions(paths, credential_active=lambda _: True, clock=lambda: now[0], binding_active=lambda _: True)


# ---------- the range list ----------

def test_canonical_ranges():
    assert canonical(['81.187.83.0/24', '81.187.88.0/24']) == ['81.187.83.0/24', '81.187.88.0/24']
    assert canonical(['2001:DB8:5:0::/48', '81.187.83.7']) == ['2001:db8:5::/48', '81.187.83.7/32']
    assert canonical(['2001:db8::1']) == ['2001:db8::1/128']
    assert canonical([]) == []


@pytest.mark.parametrize('entry,words', [
    ('81.187.83.5/24', 'write it as 81.187.83.0/24'),
    ('::ffff:81.187.83.0/120', 'IPv4 form'), ('::ffff:0:0/96', 'IPv4 form'), ('::/0', 'too broad'),
    ('0.0.0.0/0', 'too broad'), ('10.0.0.0/7', 'too broad'), ('2000::/15', 'too broad'),
    ('81.187.83.0/33', 'not an IPv4'), ('081.187.83.0/24', 'not an IPv4'), ('fe80::1%eth0', 'not an IPv4'),
    (' 81.187.83.0/24', 'not an IPv4'), ('81.187.83.0/24,', 'not an IPv4'), ('example.com', 'not an IPv4'),
    ('', 'not an IPv4'), (24, 'not an IPv4'), (None, 'not an IPv4')])
def test_bad_ranges_are_refused_with_words(entry, words):
    with pytest.raises(NetworkError, match=words):
        canonical([entry])


def test_list_cap_duplicates_and_type():
    canonical([f'10.0.{i}.0/24' for i in range(16)])
    with pytest.raises(NetworkError, match='at most 16'):
        canonical([f'10.0.{i}.0/24' for i in range(17)])
    with pytest.raises(NetworkError, match='listed twice'):
        canonical(['2001:db8::/32', '2001:0db8::/32'])
    with pytest.raises(NetworkError, match='as a list'):
        canonical('81.187.83.0/24')


def test_stored_form_must_be_exact():
    assert stored(HOME) == HOME
    for bad in ([], ['2001:DB8:5::/48'], ['81.187.83.7'], ['81.187.83.0/024'], 'x'):
        with pytest.raises(NetworkError):
            stored(bad)


@pytest.mark.parametrize('address,allowed', [
    (INSIDE, True), ('81.187.83.255', True), ('81.187.84.1', False), (OUTSIDE, False),
    ('2001:db8:5:ffff::9', True), ('2001:db8:6::1', False),
    # An IPv4 client reaching an IPv6 socket arrives mapped; it is its IPv4 address.
    ('::ffff:81.187.83.20', True), ('::ffff:198.51.100.7', False),
    ('fe80::1%eth0', False), ('', False), ('unknown', False), ('81.187.83.20, 1.2.3.4', False), (None, False)])
def test_permits_ipv4_ipv6_and_mapped(address, allowed):
    assert permits(HOME, address) is allowed
    assert permits([], address) is True, 'no limit, no address needed'


def test_ipv4_list_never_matches_ipv6_address():
    assert not permits(['81.187.83.0/24'], '2001:db8:5::1')
    assert not permits(['2001:db8:5::/48'], INSIDE)


# ---------- the store ----------

def test_limited_screen_checks_and_pairs_only_from_its_networks(screens, paths):
    now = [1_800_000_000]
    store = walls(paths, now)
    record = store.create('key', HOST, 'office', None, 'Office', 30, plugin='dashboard', allow=HOME)
    with pytest.raises(ActionError) as refused:
        store.exchange(record['code'], HOST, OUTSIDE)
    assert refused.value.code is ErrorCode.FORBIDDEN and refused.value.details == {'reason': 'screen_network'}
    # The refused attempt did not use the link.
    secret = store.exchange(record['code'], HOST, '::ffff:81.187.83.20')
    assert store.check(secret, HOST, INSIDE)['layout'] == 'office'
    seen = store.get(record['id'])['seen']
    now[0] += 3600
    with pytest.raises(ActionError) as refused:
        store.check(secret, HOST, OUTSIDE)
    assert refused.value.details == {'reason': 'screen_network'}
    assert store.get(record['id'])['seen'] == seen, 'a refused display does not count as seen'
    for address in ('', 'unknown', '2001:db8:6::1'):
        with pytest.raises(ActionError):
            store.check(secret, HOST, address)
    assert store.check(secret, HOST, '2001:db8:5::42')['layout'] == 'office'


@pytest.mark.parametrize('allow', [['81.187.83.5/24'], ['not a range'], [], ['2001:DB8::/32'], '81.187.83.0/24',
                                   ['81.187.83.0/24', '81.187.83.0/24']])
def test_unreadable_stored_limit_fails_closed(screens, paths, allow):
    now = [1_800_000_000]
    store = walls(paths, now)
    record = store.create('key', HOST, 'office', None, 'Office', 30, plugin='dashboard', allow=HOME)
    secret = store.exchange(record['code'], HOST, INSIDE)
    doc = json.loads(store.file.read_text())
    doc['walls'][record['id']]['allow'] = allow
    store.file.write_text(json.dumps(doc))
    with pytest.raises(StateError):
        store.check(secret, HOST, INSIDE)
    with pytest.raises(StateError):
        store.listing()


def test_365_days_needs_a_limit_and_clearing_it_brings_the_end_forward(screens, paths):
    now = [1_800_000_000]
    store = walls(paths, now)
    with pytest.raises(VerificationError, match='365 days only when it is limited'):
        store.create('key', HOST, 'office', None, 'Office', 365, plugin='dashboard')
    open_screen = store.create('key', HOST, 'office', None, 'Open', 30, plugin='dashboard')
    store.exchange(open_screen['code'], HOST, OUTSIDE)
    with pytest.raises(VerificationError, match='365 days only'):
        store.extend(open_screen['id'], 365)
    with pytest.raises(VerificationError, match='Choose 7, 30, 90 or 365'):
        store.extend(open_screen['id'], 180)
    record = store.create('key', HOST, 'office', None, 'Hall', 365, plugin='dashboard', allow=HOME)
    assert record['expires'] == now[0] + 365*DAY and record['allow'] == HOME
    store.exchange(record['code'], HOST, INSIDE)
    assert store.trims(store.get(record['id']))
    with store.locked():
        store._allow(record['id'], ['10.1.0.0/16'])
    assert store.get(record['id'])['allow'] == ['10.1.0.0/16']
    assert store.get(record['id'])['expires'] == now[0] + 365*DAY, 'changing the limit keeps the end date'
    now[0] += DAY
    with store.locked():
        store._allow(record['id'], [])
    cleared = store.get(record['id'])
    assert 'allow' not in cleared and cleared['expires'] == now[0] + 90*DAY
    # Clearing never extends a screen that ends sooner.
    with store.locked():
        store._allow(open_screen['id'], [])
    assert store.get(open_screen['id'])['expires'] == open_screen['expires']


def test_new_link_pairs_more_displays_and_end_unpairs_all(screens, paths):
    from boxmunge.api.wall_sessions import MAX_DEVICES
    now = [1_800_000_000]
    store = walls(paths, now)
    record = store.create('key', HOST, 'office', None, 'Office', 30, plugin='dashboard')
    first = store.exchange(record['code'], HOST, INSIDE)
    now[0] += 3600
    with store.locked():
        issued = store._link(record['id'], host=HOST)
    assert issued['id'] == record['id'] and issued['code'] != record['code']
    second = store.exchange(issued['code'], HOST, OUTSIDE)
    assert second != first
    kept = store.get(record['id'])
    assert (kept['label'], kept['layout'], kept['expires']) == ('Office', 'office', record['expires'])
    assert len(kept['devices']) == 2
    assert store.check(first, HOST, INSIDE)['layout'] == store.check(second, HOST, INSIDE)['layout'] == 'office'
    # A second link replaces an unused first one; an unused link lapses without ending the screen.
    with store.locked():
        stale = store._link(record['id'], host=HOST)
        fresh = store._link(record['id'], host=HOST)
    with pytest.raises(VerificationError, match='ended or was used'):
        store.exchange(stale['code'], HOST, INSIDE)
    now[0] += 601
    with pytest.raises(VerificationError):
        store.exchange(fresh['code'], HOST, INSIDE)
    assert store.check(first, HOST, INSIDE)
    with pytest.raises(VerificationError, match='another dashboard host'):
        with store.locked():
            store._link(record['id'], host='other.example.com')
    # The cap counts paired displays.
    for _ in range(MAX_DEVICES - 2):
        with store.locked():
            issued = store._link(record['id'])
        store.exchange(issued['code'], HOST, INSIDE)
    with pytest.raises(VerificationError, match=f'already has {MAX_DEVICES} displays'):
        with store.locked():
            store._link(record['id'])
    store.revoke(record['id'], reason='root')
    for secret in (first, second):
        with pytest.raises(VerificationError):
            store.check(secret, HOST, INSIDE)


def test_store_from_before_new_link_still_reads(screens, paths):
    now = [1_800_000_000]
    store = walls(paths, now)
    paired = store.create('key', HOST, 'office', None, 'Paired', 30, plugin='dashboard')
    secret = store.exchange(paired['code'], HOST, INSIDE)
    pending = store.create('key', HOST, 'office', None, 'Pending', 30, plugin='dashboard')
    doc = json.loads(store.file.read_text())
    for record in doc['walls'].values():
        record.pop('devices', None)
    for code in doc['codes'].values():
        code.pop('device', None)
    store.file.write_text(json.dumps(doc))
    assert store.check(secret, HOST, INSIDE)['label'] == 'Paired'
    assert store.exchange(pending['code'], HOST, INSIDE)
    assert {len(r['devices']) for r in store.listing()} == {1}


def test_one_pending_link_per_screen_is_enforced_on_read(screens, paths):
    now = [1_800_000_000]
    store = walls(paths, now)
    record = store.create('key', HOST, 'office', None, 'Office', 30, plugin='dashboard')
    doc = json.loads(store.file.read_text())
    doc['codes']['f'*64] = dict(next(iter(doc['codes'].values())), device='e'*64)
    store.file.write_text(json.dumps(doc))
    with pytest.raises(StateError):
        store.get(record['id'])


# ---------- the plugin actions ----------

def test_allow_and_link_through_passkey_approvals(screens, paths):
    from boxmunge.api.plan_text import describe
    from boxmunge.api.ui_api import UiService
    invoker = screens[0]
    params = {**feature.PARAMS, 'days': 365, 'allow': ['81.187.83.0/24', '2001:DB8:5::/48']}
    with pytest.raises((ActionError, VerificationError), match='365 days only'):
        feature.approval(screens, params={**feature.PARAMS, 'days': 365})
    created = invoker.invoke('walls.create', params, shared.PLUGIN, approval=feature.approval(screens, params=params)).data
    record = feature.store(paths).get(created['id'])
    assert record['allow'] == HOME and record['expires'] - record['created'] == 365*DAY
    service = UiService(screens[1])
    with pytest.raises(ActionError):
        service.call('wall.exchange', {'host': HOST, 'code': code_of(created['url']), 'address': OUTSIDE})
    service.call('wall.exchange', {'host': HOST, 'code': code_of(created['url']), 'address': INSIDE})

    linked = invoker.invoke('walls.link', {'id': created['id']}, shared.PLUGIN,
                            approval=feature.approval(screens, 'walls.link', {'id': created['id']})).data
    assert linked['id'] == created['id'] and linked['url'].startswith('https://ui.example.com/__boxmunge/wall?code=')
    service.call('wall.exchange', {'host': HOST, 'code': code_of(linked['url']), 'address': '2001:db8:5::7'})
    assert len(feature.store(paths).get(created['id'])['devices']) == 2

    clear = {'id': created['id'], 'allow': []}
    requested = screens[1].ceremonies.request_approval(shared.PLUGIN, 'walls.allow', clear)
    payload = screens[1].ceremonies.pending(requested['approval_id'], 'approve')['payload']
    text = describe('walls.allow', payload['params'], payload['plan'])
    assert 'Remove the network limit' in text and '90 days from now' in text
    invoker.invoke('walls.allow', clear, shared.PLUGIN, approval=feature.approval(screens, 'walls.allow', clear))
    cleared = feature.store(paths).get(created['id'])
    assert 'allow' not in cleared and cleared['expires'] - cleared['seen'] <= 90*DAY + 60

    bad = {'id': created['id'], 'allow': ['81.187.83.5/24']}
    with pytest.raises((ActionError, VerificationError), match='write it as 81.187.83.0/24'):
        feature.approval(screens, 'walls.allow', bad)
    limit = {'id': created['id'], 'allow': ['81.187.88.0/24']}
    requested = screens[1].ceremonies.request_approval(shared.PLUGIN, 'walls.allow', limit)
    payload = screens[1].ceremonies.pending(requested['approval_id'], 'approve')['payload']
    assert 'to networks 81.187.88.0/24' in describe('walls.allow', payload['params'], payload['plan'])
    invoker.invoke('walls.allow', limit, shared.PLUGIN, approval=feature.approval(screens, 'walls.allow', limit))
    assert feature.store(paths).get(created['id'])['allow'] == ['81.187.88.0/24']


def test_listing_shows_limit_and_display_count(screens, paths):
    from tests.api.test_walls_list import listing
    params = {**feature.PARAMS, 'allow': ['81.187.83.0/24']}
    created = screens[0].invoke('walls.create', params, shared.PLUGIN,
                                approval=feature.approval(screens, params=params)).data
    feature.store(paths).exchange(code_of(created['url']), HOST, INSIDE)
    row = listing(screens)['walls'][0]
    assert row['allow'] == ['81.187.83.0/24'] and row['displays'] == 1
    assert not any(len(str(value)) == 64 and key != 'id' for key, value in row.items()), 'no display digests'



def test_screens_without_new_features_are_stored_as_0136_reads_them(screens, paths):
    # A rollback to 0.13.6 reads only its exact record and code fields.
    now = [1_800_000_000]
    store = walls(paths, now)
    paired = store.create('key', HOST, 'office', None, 'Paired', 30, plugin='dashboard')
    store.exchange(paired['code'], HOST, INSIDE)
    store.create('key', HOST, 'office', None, 'Pending', 30, plugin='dashboard')
    doc = json.loads(store.file.read_text())
    old = {'credential', 'plugin', 'host', 'layout', 'project', 'label', 'created', 'seen', 'expires'}
    assert all(set(record) == old for record in doc['walls'].values())
    assert all(set(code) == {'id', 'expires'} for code in doc['codes'].values())
    # A limit or a New-link display is written out, and read back the same.
    limited = store.create('key', HOST, 'office', None, 'Limited', 30, plugin='dashboard', allow=HOME)
    with store.locked():
        issued = store._link(paired['id'])
    store.exchange(issued['code'], HOST, INSIDE)
    doc = json.loads(store.file.read_text())
    assert doc['walls'][limited['id']]['allow'] == HOME and len(doc['walls'][paired['id']]['devices']) == 2
    assert len(store.get(paired['id'])['devices']) == 2
