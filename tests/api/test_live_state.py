# SPDX-License-Identifier: Apache-2.0
"""apid's live state: one collector, cached reads, tiered health, one fan-out."""
import time
from types import SimpleNamespace

import pytest

from boxmunge.api import live_state, plugin_scope, sse
from boxmunge.api.live_state import collector, sources
from boxmunge.api.live_state.collector import LiveState, Unavailable

WALL = "2026-12-19T00:00:00Z"


class FakeHost:
    def __init__(self):
        self.passes = {"fast": 0, "slow": 0}
        self.fail_fast = None

    def health_pass(self, tier, *, log, skip_root):
        assert skip_root is True    # the collector never runs root's checks
        if tier == "fast" and self.fail_fast:
            raise RuntimeError(self.fail_fast)
        self.passes[tier] += 1
        return [{"name": "permissions" if tier == "fast" else "docker", "status": "ok", "detail": tier}]

    def health_assemble(self, checks, *, merge_root):
        assert merge_root is True   # and always merges root's record
        return [{**c, "root_at": None} for c in sorted(checks, key=lambda c: c["name"])]


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class Manual(LiveState):
    """Steps only when the test says so."""

    def _demand(self):
        self._last_demand = self._clock()


@pytest.fixture
def loaders(monkeypatch):
    data = {"status": {"projects": [{"project": "shop"}, {"project": "wiki"}]},
            "jobs": {"jobs": [], "unreadable": []}, "status_error": None, "calls": {"status": 0, "jobs": 0}}

    def load_status(paths):
        data["calls"]["status"] += 1
        if data["status_error"]:
            raise RuntimeError(data["status_error"])
        return data["status"]

    def load_jobs(paths, host, schemas):
        data["calls"]["jobs"] += 1
        return data["jobs"]
    monkeypatch.setattr(sources, "load_status", load_status)
    monkeypatch.setattr(sources, "load_jobs", load_jobs)
    return data


@pytest.fixture
def state(paths, loaders):
    paths.jobs_queue.mkdir(parents=True, exist_ok=True)
    clock, host, logged = Clock(), FakeHost(), []
    value = Manual(paths, host, None, clock=clock, wall=lambda: WALL, log=logged.append)
    value.clock, value.host, value.logged = clock, host, logged
    yield value
    value.stop()


def settle(state):
    thread = state._slow
    if thread is not None:
        thread.join(5)


def step(state):
    state.step()
    settle(state)


def test_reads_are_versioned_copies_with_their_age(state, loaders):
    step(state)
    first = state.version
    status = state.read("status")
    assert status["projects"][1]["project"] == "wiki"
    assert status["collected_at"] == WALL and status["stale"] is None
    status["projects"].clear()                      # a caller's copy, never the cache
    assert len(state.read("status")["projects"]) == 2
    state.clock.now += 3
    step(state)
    assert state.version == first and loaders["calls"]["status"] == 1   # nothing changed: no reload, no bump
    loaders["status"] = {"projects": [{"project": "shop"}]}
    state.clock.now += collector.SAFETY
    step(state)
    assert state.version > first and state.read("status")["projects"] == [{"project": "shop"}]


def test_health_runs_in_tiers_with_per_check_age(state):
    step(state)
    assert state.host.passes == {"fast": 1, "slow": 1}
    health = state.read("health")
    assert {c["name"]: c["tier"] for c in health["checks"]} == {"docker": "slow", "permissions": "fast"}
    assert all(c["checked_at"] == WALL for c in health["checks"]) and health["exit_code"] == 0
    for _ in range(12):                              # one minute of ticks
        state.clock.now += 5
        step(state)
    assert state.host.passes["fast"] == 13
    assert state.host.passes["slow"] == 2


def test_a_job_change_reloads_jobs_and_brings_the_slow_tier_forward(state, loaders, paths):
    step(state)
    state.clock.now += collector.EVENT_GAP
    (paths.jobs_dir / "01J0000000000000000000000.json").write_text("{}")
    loaders["jobs"] = {"jobs": [{"id": "j1", "project": "shop"}], "unreadable": []}
    step(state)
    assert loaders["calls"]["jobs"] == 2 and state.read("jobs")["jobs"][0]["id"] == "j1"
    assert state.host.passes["slow"] == 1
    state.clock.now += collector.EVENT_DELAY
    step(state)
    assert state.host.passes["slow"] == 2           # long before SLOW_EVERY


def test_a_failed_collection_is_stale_with_its_reason(state, loaders):
    loaders["status_error"] = "state unreadable"
    step(state)
    with pytest.raises(Unavailable, match="state unreadable"):
        state.read("status", wait=0)
    loaders["status_error"] = None
    state.clock.now += collector.SAFETY
    step(state)
    assert state.read("status")["stale"] is None
    before = state.version
    loaders["status_error"] = "disk gone"
    state.clock.now += collector.SAFETY
    step(state)
    read = state.read("status")
    assert read["projects"] and read["stale"] == "Not refreshed: RuntimeError: disk gone"
    assert state.version > before and len(state.logged) == 2


def test_a_section_nobody_refreshes_reads_as_stale(state):
    step(state)
    state.clock.now += 60
    assert state.read("jobs")["stale"] == "Not refreshed for 60 s."
    assert "health checks last ran" in state.read("health")["stale"]


def test_a_failing_health_tier_keeps_the_last_results_marked_stale(state):
    step(state)
    state.host.fail_fast = "boom"
    state.clock.now += 5
    step(state)
    health = state.read("health")
    assert health["checks"] and health["stale"] == "Not refreshed: RuntimeError: boom"


def test_fresh_health_runs_both_tiers_now_and_is_shared(state):
    step(state)
    state.fresh_health()
    state.fresh_health()
    assert state.host.passes == {"fast": 2, "slow": 2}


def test_each_caller_filters_its_own_copy_of_the_shared_cache(state, monkeypatch):
    step(state)
    allowed = {"plugin:a": {"shop"}, "plugin:b": {"wiki"}}
    monkeypatch.setattr(plugin_scope, "permits",
                        lambda paths, grant, name, project: project in allowed[grant.principal.id])
    grant = {key: SimpleNamespace(principal=SimpleNamespace(id=key)) for key in allowed}
    seen_a = plugin_scope.filter_result(grant["plugin:a"], "status.get", state.read("status"), state.paths)
    seen_b = plugin_scope.filter_result(grant["plugin:b"], "status.get", state.read("status"), state.paths)
    assert [r["project"] for r in seen_a["projects"]] == ["shop"]
    assert [r["project"] for r in seen_b["projects"]] == ["wiki"]
    assert len(state.read("status")["projects"]) == 2


def test_a_reconnecting_stream_recomputes_nothing(state, loaders):
    step(state)
    reads = {"status.get": lambda: state.read("status"), "health.get": lambda: state.read("health"),
             "jobs.list": lambda: state.read("jobs")}
    before = (dict(loaders["calls"]), dict(state.host.passes))
    for _ in range(3):                              # three rotations
        stream = sse.EventStream("/v1/events", None, lambda name, params: reads[name](), live=state)
        assert any(b"event: snapshot" in chunk for chunk in stream.initial)
        stream.close()
    assert (loaders["calls"], state.host.passes) == before


def test_a_new_stream_does_not_wait_for_the_first_health_pass(state, loaders):
    state._refresh("status", sources.status_token(state.paths), state.clock.now)
    state._refresh("jobs", sources.jobs_token(state.paths), state.clock.now)
    reads = {"status.get": lambda: state.read("status"), "jobs.list": lambda: state.read("jobs")}
    stream = sse.EventStream("/v1/events", None, lambda name, params: reads[name](), live=state)
    snapshot = next(chunk for chunk in stream.initial if b"event: snapshot" in chunk).decode()
    assert '"health":null' in snapshot and '"pending":["health"]' in snapshot
    stream.close()


def test_the_collector_thread_stops_after_the_last_subscriber(paths, loaders):
    paths.jobs_queue.mkdir(parents=True, exist_ok=True)
    state = LiveState(paths, FakeHost(), None, linger=0.05, tick=0.01, log=lambda m: None)
    try:
        subscription = state.subscribe()
        assert state.read("status")["projects"]
        time.sleep(0.2)
        assert state.running                         # a subscriber holds it past the linger
        subscription.close()
        deadline = time.monotonic() + 3
        while state.running and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not state.running and state.threads_started == 1
        state.read("jobs")                           # a read starts it again, briefly
        assert state.threads_started == 2
    finally:
        state.stop()


def test_handlers_compute_live_without_a_collector_and_read_it_with_one(paths, monkeypatch, loaders):
    from boxmunge.api.actions import jobs as jobs_action
    from boxmunge.api.live_state.reads import cached_read
    assert cached_read(paths, "status") is None
    state = live_state.enable(paths, FakeHost(), None)
    try:
        assert live_state.get(paths) is state and not state.running   # nothing runs until a read
        loaders["jobs"] = {"jobs": [{"id": "a", "project": "shop"}, {"id": "b", "project": "wiki"}],
                           "unreadable": []}
        paths.jobs_queue.mkdir(parents=True, exist_ok=True)
        ctx = SimpleNamespace(paths=paths)
        answer = jobs_action._jobs_list({"project": "wiki"}, ctx)
        assert [j["id"] for j in answer["jobs"]] == ["b"] and "unreadable" not in answer
    finally:
        live_state.disable(paths)
    assert live_state.get(paths) is None


def test_a_read_that_restarts_the_idle_collector_gets_current_data(paths, loaders):
    paths.jobs_queue.mkdir(parents=True, exist_ok=True)
    state = LiveState(paths, FakeHost(), None, linger=0.05, tick=0.01, log=lambda m: None)
    try:
        state.read("status")
        deadline = time.monotonic() + 3
        while state.running and time.monotonic() < deadline:
            time.sleep(0.01)
        assert not state.running
        loaders["status"] = {"projects": [{"project": "new"}]}
        paths.projects.mkdir(parents=True, exist_ok=True)
        (paths.projects / "new").mkdir()             # the status token moves
        answer = state.read("status")
        assert answer["projects"] == [{"project": "new"}] and answer["stale"] is None
    finally:
        state.stop()


def test_a_stuck_slow_pass_reads_as_stale_and_does_not_pile_up(state):
    import threading
    gate = threading.Event()
    original = state.host.health_pass

    def stuck(tier, *, log, skip_root):
        if tier == "slow" and state.host.passes["slow"] >= 1:
            gate.wait(5)
        return original(tier, log=log, skip_root=skip_root)
    state.host.health_pass = stuck
    step(state)
    state.clock.now += collector.SLOW_EVERY
    state.step()                                    # the second slow pass hangs
    state.clock.now += collector.SLOW_DEADLINE + 1
    state.step()
    assert "stuck" in state.read("health")["stale"]
    assert state.logged and state._slow is not None
    gate.set()
    settle(state)
    state.clock.now += 1
    state.step()
    assert state.read("health")["stale"] is None


def test_fresh_health_stops_waiting_for_another_full_run(state, monkeypatch):
    step(state)
    monkeypatch.setattr(collector, "FRESH_WAIT", 0.05)
    state._fresh_lock.acquire()
    try:
        assert "still going" in state.fresh_health()["stale"]
    finally:
        state._fresh_lock.release()


def test_jobs_list_never_asks_for_more_than_the_section_keeps():
    from boxmunge.api.actions import build_registry
    limit = build_registry().get("jobs.list").params["properties"]["limit"]["maximum"]
    assert limit <= sources.JOBS_KEPT


def test_the_jobs_section_keeps_what_any_jobs_list_answer_can_show(monkeypatch):
    monkeypatch.setattr(sources, "JOBS_KEPT", 2)
    jobs = [{"id": str(i), "project": "shop" if i < 4 else "wiki"} for i in range(6)]
    assert [j["id"] for j in sources.newest(jobs)] == ["0", "1", "4", "5"]
