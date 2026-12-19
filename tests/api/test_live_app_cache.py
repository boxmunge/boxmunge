# SPDX-License-Identifier: Apache-2.0
"""apid's app data cache: validity token, staleness, per-principal keys."""
import json
import os
import threading
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from boxmunge.api import live_state
from boxmunge.api.actions import apps
from boxmunge.api.live_state import app_cache
from boxmunge.api.live_state.app_cache import AppCache
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.paths import BoxPaths

PARAMS = {"project": "shop", "name": "stats"}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Hub:
    def __init__(self):
        self.generations = {}

    def generation(self, project):
        return self.generations.get(project, 0)


class Relay:
    def __init__(self):
        self.calls, self.fail, self.gate = [], None, None
        self.catalogs = 0

    def data(self, params, principal):
        self.calls.append((principal.id, dict(params)))
        if self.gate is not None:
            self.gate.wait(2)
        if self.fail is not None:
            raise self.fail
        return {"json": json.dumps({"n": len(self.calls), "who": principal.id})}

    def catalog(self, project):
        self.catalogs += 1
        return {"project": project, "data": [], "actions": []}


def who(name):
    return SimpleNamespace(id=name)


@pytest.fixture
def box(tmp_path):
    paths = BoxPaths(tmp_path)
    paths.jobs_queue.mkdir(parents=True)
    paths.deploy_state.mkdir(parents=True)
    clock = Clock()
    cache = AppCache(clock=clock, wall=lambda: datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc))
    return SimpleNamespace(paths=paths, clock=clock, cache=cache, relay=Relay())


def read(box, principal="alice", params=PARAMS):
    return box.cache.data(box.relay, dict(params), who(principal), box.paths)


def wait_for(predicate):
    deadline = time.monotonic() + 2
    while not predicate():
        assert time.monotonic() < deadline, "background refresh did not finish"
        time.sleep(0.005)


def touch_later(path):
    # Ensure a visible mtime change even on coarse filesystems.
    stat = os.stat(path)
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))


def test_hit_within_ttl_makes_no_relay_call(box):
    first = read(box)
    box.clock.now += 9
    second = read(box)
    assert len(box.relay.calls) == 1
    assert second == first and second["stale"] is None and second["fetched_at"] == "2026-12-19T12:00:00Z"
    second["json"] = "mutated"
    assert read(box)["json"] == first["json"]  # copies, never the stored dict


def test_expired_serves_stale_and_refreshes_once(box):
    first = read(box)
    box.clock.now += 11
    box.relay.gate = threading.Event()
    stale = [read(box) for _ in range(3)]
    assert all(value["json"] == first["json"] and value["stale"] == "refreshing" for value in stale)
    box.relay.gate.set()
    wait_for(lambda: len(box.relay.calls) == 2 and not box.cache.entries[next(iter(box.cache.entries))].refreshing)
    fresh = read(box)
    assert fresh["stale"] is None and json.loads(fresh["json"])["n"] == 2 and len(box.relay.calls) == 2


def test_job_record_write_forces_synchronous_refetch(box):
    read(box)
    (box.paths.jobs_dir / "job-1.json").write_text("{}")
    touch_later(box.paths.jobs_dir)
    assert json.loads(read(box)["json"])["n"] == 2


def test_queue_change_forces_synchronous_refetch(box):
    read(box)
    touch_later(box.paths.jobs_queue)
    assert json.loads(read(box)["json"])["n"] == 2


def test_deploy_state_write_forces_synchronous_refetch(box):
    read(box)
    state = box.paths.project_deploy_state("shop")
    state.write_text("{}")  # absent -> present
    assert json.loads(read(box)["json"])["n"] == 2
    touch_later(state)
    assert json.loads(read(box)["json"])["n"] == 3
    assert json.loads(read(box)["json"])["n"] == 3


def test_app_event_generation_forces_refetch_and_hub_is_never_created(box):
    read(box)
    assert not hasattr(box.relay, "_event_hub")
    box.relay._event_hub = Hub()
    assert json.loads(read(box)["json"])["n"] == 1  # generation 0 == no hub
    box.relay._event_hub.generations["shop"] = 1
    assert json.loads(read(box)["json"])["n"] == 2
    box.relay._event_hub.generations["other"] = 5
    assert json.loads(read(box)["json"])["n"] == 2


def test_stale_entry_with_changed_token_never_served(box):
    read(box)
    box.clock.now += 11
    touch_later(box.paths.jobs_dir)
    value = read(box)
    assert value["stale"] is None and json.loads(value["json"])["n"] == 2


def test_hub_publish_bumps_project_generation():
    from boxmunge.app_event_hub import AppEventHub, Provider
    hub = AppEventHub(SimpleNamespace(paths=None))
    provider = Provider(hub, "shop", {})
    with hub.lock:
        provider.publish("changed", {"x": 1})
        provider.publish("changed", {"x": 2})
    assert hub.generation("shop") == 2 and hub.generation("other") == 0


def test_keys_are_per_principal(box):
    alice = read(box, "alice")
    bob = read(box, "bob")
    assert json.loads(alice["json"])["who"] == "alice" and json.loads(bob["json"])["who"] == "bob"
    assert json.loads(read(box, "bob")["json"])["who"] == "bob"
    assert len(box.relay.calls) == 2


def test_arguments_and_cursor_are_part_of_the_key(box):
    read(box)
    read(box, params={**PARAMS, "arguments": '{"a":1}'})
    read(box, params={**PARAMS, "cursor": "c1"})
    read(box, params={**PARAMS, "arguments": '{"a":1}'})
    assert len(box.relay.calls) == 3


def test_concurrent_misses_share_one_call(box):
    box.relay.gate = threading.Event()
    results = []
    threads = [threading.Thread(target=lambda: results.append(read(box))) for _ in range(5)]
    for thread in threads:
        thread.start()
    wait_for(lambda: len(box.cache.flights) == 1 and len(box.relay.calls) == 1)
    time.sleep(0.05)
    box.relay.gate.set()
    for thread in threads:
        thread.join(2)
    assert len(box.relay.calls) == 1 and len(results) == 5
    assert len({value["json"] for value in results}) == 1


def test_miss_error_backs_off_briefly_and_is_not_kept(box):
    box.relay.fail = ActionError(ErrorCode.UNAVAILABLE, "app down")
    with pytest.raises(ActionError, match="app down"):
        read(box)
    box.relay.fail = None
    with pytest.raises(ActionError, match="app down"):  # the broken app is not asked again at once
        read(box)
    assert len(box.relay.calls) == 1
    box.clock.now += app_cache.ERROR_BACKOFF
    assert json.loads(read(box)["json"])["n"] == 2


def test_the_backoff_raises_a_fresh_error_with_the_app_context(box):
    from boxmunge.api.result import AppError
    original = AppError(ErrorCode.APP_REJECTED, "shop", "stats", "listener refused")
    box.relay.fail = original
    with pytest.raises(AppError):
        read(box)
    with pytest.raises(AppError) as again:
        read(box)
    assert again.value is not original
    assert (again.value.code, again.value.message, again.value.project, again.value.endpoint) == (
        ErrorCode.APP_REJECTED, "listener refused", "shop", "stats")


def test_the_backoff_keeps_the_error_details_as_its_own_copy(box):
    from boxmunge.api.result import AppError
    for original in (ActionError(ErrorCode.UNAVAILABLE, "app down", {"retry_in": 5}),
                     AppError(ErrorCode.APP_REJECTED, "shop", "stats", "refused")):
        original.details = original.details or {"why": ["x"]}
        box.clock.now += app_cache.ERROR_BACKOFF
        box.relay.fail = original
        with pytest.raises(ActionError):
            read(box, params={**PARAMS, "arguments": original.message})
        with pytest.raises(ActionError) as again:
            read(box, params={**PARAMS, "arguments": original.message})
        assert again.value.details == original.details and again.value.details is not original.details
        assert again.value.to_dict() == original.to_dict()


def test_two_plugins_with_the_same_arguments_never_share_an_entry(box):
    args = {**PARAMS, "arguments": '{"a":1}', "cursor": "c"}
    assert json.loads(read(box, "plugin:a", params=args)["json"])["who"] == "plugin:a"
    assert json.loads(read(box, "plugin:b", params=args)["json"])["who"] == "plugin:b"
    assert len(box.relay.calls) == 2


def test_a_refresh_failure_names_only_the_error_type(box):
    read(box)
    box.relay.fail = RuntimeError("/srv/secret/path exploded")
    box.clock.now += 11
    read(box)
    wait_for(lambda: all(entry.error is not None and not entry.refreshing for entry in box.cache.entries.values()))
    assert read(box)["stale"] == "Refresh failed unexpectedly (RuntimeError)."


def test_a_follower_stops_waiting_for_a_stuck_fetch(box, monkeypatch):
    monkeypatch.setattr(app_cache, "FLIGHT_WAIT", 0.05)
    box.relay.gate = threading.Event()
    leader = threading.Thread(target=lambda: read(box))
    leader.start()
    wait_for(lambda: len(box.cache.flights) == 1)
    with pytest.raises(ActionError, match="slow to answer"):
        read(box)
    box.relay.gate.set()
    leader.join(2)


def test_the_byte_budget_evicts_the_oldest(box, monkeypatch):
    monkeypatch.setattr(app_cache, "MAX_BYTES", 60)
    for index in range(4):
        read(box, params={**PARAMS, "cursor": str(index)})
    assert box.cache.bytes <= 60 and len(box.cache.entries) < 4


def test_refresh_failure_serves_stale_reason_then_error_past_max_stale(box):
    first = read(box)
    box.relay.fail = ActionError(ErrorCode.APP_REJECTED, "listener refused")
    box.clock.now += 11
    assert read(box)["stale"] == "refreshing"
    wait_for(lambda: all(entry.error is not None and not entry.refreshing for entry in box.cache.entries.values()))
    value = read(box)
    assert value["stale"] == "listener refused" and value["json"] == first["json"]
    box.clock.now += app_cache.MAX_STALE
    with pytest.raises(ActionError, match="listener refused"):
        read(box)


def test_lru_bound(box):
    box.cache.max_entries = 3
    for index in range(5):
        read(box, params={**PARAMS, "cursor": str(index)})
    assert len(box.cache.entries) == 3


def test_catalog_cached_with_ttl_and_token(box):
    assert box.cache.catalog(box.relay, "shop", box.paths)["project"] == "shop"
    box.cache.catalog(box.relay, "shop", box.paths)
    assert box.relay.catalogs == 1
    box.clock.now += 61
    box.cache.catalog(box.relay, "shop", box.paths)
    assert box.relay.catalogs == 2
    touch_later(box.paths.jobs_dir)
    result = box.cache.catalog(box.relay, "shop", box.paths)
    assert box.relay.catalogs == 3 and "fetched_at" not in result


def handler_ctx(box, principal="alice"):
    return SimpleNamespace(paths=box.paths, app_relay=box.relay, principal=who(principal))


def test_handlers_do_not_cache_without_live_state(box):
    assert live_state.get(box.paths) is None
    ctx = handler_ctx(box)
    first = apps._data(dict(PARAMS), ctx)
    apps._data(dict(PARAMS), ctx)
    apps._catalog({"project": "shop"}, ctx)
    apps._catalog({"project": "shop"}, ctx)
    assert len(box.relay.calls) == 2 and box.relay.catalogs == 2
    assert "fetched_at" not in first and "stale" not in first
    assert not hasattr(box.relay, "_live_app_cache")


def test_handlers_cache_on_serving_apid_and_results_match_schema(box, monkeypatch):
    monkeypatch.setitem(live_state._STATES, str(box.paths.root), object())
    ctx = handler_ctx(box)
    first = apps._data(dict(PARAMS), ctx)
    again = apps._data(dict(PARAMS), ctx)
    apps._catalog({"project": "shop"}, ctx)
    apps._catalog({"project": "shop"}, ctx)
    assert len(box.relay.calls) == 1 and box.relay.catalogs == 1 and again == first
    assert validate(apps.DATA_RESULT, first) == [] and first["stale"] is None and first["fetched_at"].endswith("Z")
    assert apps._data(dict(PARAMS), handler_ctx(box, "bob")) != first
