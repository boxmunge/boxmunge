# SPDX-License-Identifier: Apache-2.0
"""Coalesced status screen readers are bounded and the appearance keys never collide."""
import threading

import pytest

from plugins.wall_cache import Cache
from plugins import wall_api, wall_guard


def test_followers_beyond_the_cap_fail_fast_and_release_their_place():
    cache, release, started = Cache(followers=1), threading.Event(), threading.Event()
    results = []

    def slow():
        started.set()
        release.wait(5)
        return 'v'

    leader = threading.Thread(target=lambda: results.append(cache.get('k', slow)))
    leader.start()
    assert started.wait(5)
    follower = threading.Thread(target=lambda: results.append(cache.get('k', slow)))
    follower.start()
    while cache.followers < 1:
        pass
    with pytest.raises(ValueError, match='busy'):
        cache.get('k', slow)
    release.set()
    leader.join(5), follower.join(5)
    assert results == ['v', 'v'] and cache.followers == 0


def test_wall_api_and_guard_use_distinct_appearance_cache_keys():
    import inspect
    assert "('appearance', 'layout')" in inspect.getsource(wall_api)
    assert "('appearance', 'theme')" in inspect.getsource(wall_guard)


def test_layout_display_omits_owner_only_panel_types():
    from plugins import wall_api
    panel = lambda pid, kind: {'id': pid, 'type': kind, 'title': pid, 'at': [0, 0, 1, 1]}
    record = {'id': 'x', 'revision': 1, 'document': {'format': 1, 'id': 'x', 'title': 't', 'scope': 'box', 'grid': 12,
              'panels': [panel('a', 'stat'), panel('b', 'app-panels')]}}
    shown = wall_api._display(record)['document']['panels']
    assert [item['id'] for item in shown] == ['a']
