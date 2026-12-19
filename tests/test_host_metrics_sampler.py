# SPDX-License-Identifier: Apache-2.0
"""Sample building, the ring buffer and one shared sampler for many readers."""
from __future__ import annotations

import json
import threading
import time

import pytest

from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics import NOT_MAPPED, UNREADABLE, DailyWarnings, Missing
from boxmunge.host_metrics.samples import build_sample
from boxmunge.host_metrics.sampler import Sampler, SamplerFailed, shared


def units(projects=None, staging=None) -> dict:
    """A reading's projects: production {name: containers}, staging likewise."""
    return {PRODUCTION: projects or {}, STAGING: staging or {}}


def reading(t: float, *, cpu=(100, 1000, 2), net=(0, 0), io=(0, 0), projects=None, staging=None) -> dict:
    return {"t": t, "cpu": cpu, "memory": (8000, 6000), "network": net, "disk_io": io,
            "disk_space": (40, 100), "projects": units(projects, staging)}


def counters(cpu=0, mem=10, io=(0, 0), net=(0, 0)) -> dict:
    return {"cpu_usec": cpu, "mem_bytes": mem, "io": io, "net": net}


def test_rates_and_percentages_over_the_interval() -> None:
    prev = reading(0.0, cpu=(100, 1000, 2), net=(1000, 2000), io=(0, 0),
                   projects={"shop": {"a": counters(cpu=0, net=(0, 0), io=(0, 0))}, "blog": {}})
    cur = reading(2.0, cpu=(300, 2000, 2), net=(3000, 6000), io=(4096, 8192),
                  projects={"shop": {"a": counters(cpu=1_000_000, mem=50, net=(200, 400), io=(20, 40))},
                            "blog": {}})
    sample = build_sample(prev, cur, 7, "2026-12-18T10:00:00Z")
    assert sample["seq"] == 7 and sample["unavailable"] == []
    assert sample["box"] == {"cpu_pct": 20.0, "mem_used_bytes": 2000, "mem_total_bytes": 8000,
                             "net_rx_bytes_per_s": 1000, "net_tx_bytes_per_s": 2000,
                             "disk_read_bytes_per_s": 2048, "disk_write_bytes_per_s": 4096,
                             "disk_used_bytes": 40, "disk_total_bytes": 100}
    blog, shop = sample["projects"]
    # 1 s of CPU over 2 s on a 2-CPU box is a quarter of the box.
    assert shop == {"project": "shop", "containers": 1, "cpu_pct": 25.0, "mem_bytes": 50,
                    "net_rx_bytes_per_s": 100, "net_tx_bytes_per_s": 200,
                    "disk_read_bytes_per_s": 10, "disk_write_bytes_per_s": 20, "unavailable": None,
                    "staging": None}
    # Nothing running: no values to chart, said so, never zeros.
    assert blog == {"project": "blog", "containers": 0, "cpu_pct": None, "mem_bytes": None,
                    "net_rx_bytes_per_s": None, "net_tx_bytes_per_s": None, "disk_read_bytes_per_s": None,
                    "disk_write_bytes_per_s": None, "unavailable": "no running containers", "staging": None}


def test_a_running_staging_copy_is_nested_under_its_project_never_its_own_row() -> None:
    prev = reading(0.0, projects={"blog": {}, "shop": {"a": counters()}},
                   staging={"blog": {"s": counters(cpu=0)}})
    cur = reading(2.0, projects={"blog": {}, "shop": {"a": counters()}},
                  staging={"blog": {"s": counters(cpu=500_000, mem=70)}, "shop": {"t": counters()}})
    blog, shop = build_sample(prev, cur, 1, "2026-12-18T10:00:00Z")["projects"]
    # Production stopped, staging up: the project says both, apart.
    assert blog["containers"] == 0 and blog["unavailable"] == "no running containers"
    assert blog["staging"] == {"containers": 1, "cpu_pct": 12.5, "mem_bytes": 70,
                               "net_rx_bytes_per_s": 0, "net_tx_bytes_per_s": 0, "disk_read_bytes_per_s": 0,
                               "disk_write_bytes_per_s": 0, "unavailable": None}
    # A staging copy that just started has no rate yet, like any new container.
    assert shop["containers"] == 1 and shop["staging"]["cpu_pct"] is None
    assert shop["staging"]["unavailable"] == "container started"


def test_missing_sources_are_null_with_a_reason_never_zero() -> None:
    prev = reading(0.0)
    cur = {**reading(2.0), "cpu": Missing(UNREADABLE, "Cannot read /proc/stat: gone"),
           "disk_space": Missing(UNREADABLE, "Cannot read the filesystem at /: denied"),
           "projects": Missing(NOT_MAPPED, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")}
    sample = build_sample(prev, cur, 1, "2026-12-18T10:00:00Z")
    assert sample["box"]["cpu_pct"] is None
    assert sample["box"]["disk_used_bytes"] is None and sample["box"]["disk_total_bytes"] is None
    assert sample["box"]["net_rx_bytes_per_s"] == 0   # a real, readable zero
    assert sample["projects"] == []
    assert {(u["metric"], u["reason"]) for u in sample["unavailable"]} == {
        ("cpu", UNREADABLE), ("disk_space", UNREADABLE), ("projects", NOT_MAPPED)}
    assert "/" not in json.dumps(sample)   # no path or socket reaches a plugin


def test_project_counter_problems_null_only_what_they_touch() -> None:
    prev = reading(0.0, projects={"shop": {"a": counters(io=Missing(UNREADABLE, "Cannot read /sys/fs/cgroup/x/io.stat: gone"))}})
    cur = reading(2.0, projects={"shop": {"a": counters(cpu=4000, io=Missing(UNREADABLE, "Cannot read /sys/fs/cgroup/x/io.stat: gone"))}})
    row = build_sample(prev, cur, 1, "2026-12-18T10:00:00Z")["projects"][0]
    assert row["disk_read_bytes_per_s"] is None and row["disk_write_bytes_per_s"] is None
    assert row["cpu_pct"] == 0.1 and row["net_rx_bytes_per_s"] == 0
    assert row["unavailable"] == UNREADABLE


@pytest.mark.parametrize("before,after,reason", [
    ({}, {"a": counters()}, "container started"),
    ({"a": counters(cpu=500)}, {"a": counters(cpu=100)}, "went backwards"),
])
def test_new_or_restarted_containers_null_rates_for_one_sample(before, after, reason) -> None:
    row = build_sample(reading(0.0, projects={"shop": before}), reading(2.0, projects={"shop": after}),
                       1, "2026-12-18T10:00:00Z")["projects"][0]
    assert row["cpu_pct"] is None and reason in row["unavailable"]
    assert row["mem_bytes"] == 10   # not a rate: always shown


def test_box_counter_going_backwards_is_null() -> None:
    sample = build_sample(reading(0.0, net=(500, 500)), reading(2.0, cpu=(200, 2000, 2), net=(100, 900)), 1, "2026-12-18T10:00:00Z")
    assert sample["box"]["net_rx_bytes_per_s"] is None
    assert [u["metric"] for u in sample["unavailable"]] == ["network"]


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_ring_buffer_keeps_the_window_and_honours_after_and_limit() -> None:
    clock = Clock()
    sampler = Sampler(lambda: reading(0.0), interval=2.0, window=10.0, clock=clock,
                      wall=lambda: "2026-12-18T10:00:00Z", epoch=0)
    for _ in range(9):
        clock.now += 2.0
        sampler.tick()
    sampler._thread = threading.current_thread()   # keep snapshot() from starting a thread
    data = sampler.snapshot()
    assert [s["seq"] for s in data["samples"]] == [4, 5, 6, 7, 8]   # 10 s / 2 s
    assert data["interval_s"] == 2 and data["window_s"] == 10 and data["cpus"] == 2
    assert [s["seq"] for s in sampler.snapshot(after=6)["samples"]] == [7, 8]
    assert [s["seq"] for s in sampler.snapshot(limit=2)["samples"]] == [7, 8]
    assert sampler.snapshot(after=8)["samples"] == []


def test_many_readers_share_one_thread_and_one_read_per_tick() -> None:
    reads = []
    def read():
        reads.append(time.monotonic())
        return reading(0.0)
    sampler = Sampler(read, interval=0.05, window=1.0)
    try:
        barrier = threading.Barrier(20)
        def viewer():
            barrier.wait()
            for _ in range(5):
                sampler.snapshot()
                time.sleep(0.02)
        threads = [threading.Thread(target=viewer) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert sampler.threads_started == 1
        # About one read per interval over ~0.1 s, not one per viewer call (100 calls).
        assert len(reads) < 10
        deadline = time.monotonic() + 2
        while not sampler.snapshot()["samples"] and time.monotonic() < deadline:
            time.sleep(0.02)
        assert sampler.snapshot()["samples"]
    finally:
        sampler.stop()


def test_the_thread_stops_after_the_linger_and_restarts_fresh_on_demand() -> None:
    sampler = Sampler(lambda: reading(0.0), interval=0.01, window=1.0, linger=0.05)
    try:
        first = sampler.snapshot()["since"]
        deadline = time.monotonic() + 2
        while sampler._thread is not None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert sampler._thread is None
        seq = sampler._seq
        time.sleep(1.1)   # since has one-second resolution
        again = sampler.snapshot()
        assert sampler.threads_started == 2 and again["since"] != first
        assert all(s["seq"] > seq for s in again["samples"])   # seq keeps counting
    finally:
        sampler.stop()


def test_a_failure_is_refused_for_the_backoff_then_restarts() -> None:
    logged = []
    calls = []
    def read():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("parser bug")
        return reading(0.0)
    sampler = Sampler(read, interval=0.01, window=1.0, backoff=0.3,
                      on_failure=lambda message, retry_in: logged.append((message, retry_in)))
    try:
        sampler.snapshot()
        deadline = time.monotonic() + 2
        while sampler._failure is None and time.monotonic() < deadline:
            time.sleep(0.01)
        for _ in range(3):   # every read in the backoff fails; none restarts the thread
            with pytest.raises(SamplerFailed, match="parser bug"):
                sampler.snapshot()
        assert sampler.threads_started == 1
        assert logged == [("RuntimeError: parser bug", None)]   # no self-retry: "stopped"
        time.sleep(0.35)
        sampler.snapshot()
        assert sampler.threads_started == 2
    finally:
        sampler.stop()


def test_seq_starts_at_the_process_epoch_so_old_cursors_stay_below() -> None:
    before = Sampler(lambda: reading(0.0), epoch=1000)
    before._thread = threading.current_thread()
    for _ in range(3):
        before.tick()
    old_cursor = before.snapshot()["samples"][-1]["seq"]
    restarted = Sampler(lambda: reading(0.0))   # a new process, a later epoch
    assert restarted._seq >= int(time.time()) - 1 > old_cursor


def test_daily_warnings_log_each_key_once_per_period() -> None:
    now = [0.0]
    logged = []
    warnings = DailyWarnings(logged.append, clock=lambda: now[0])
    for _ in range(3):
        warnings.warn("disk_io", "Cannot read /proc/diskstats")
    warnings.warn("project shop", "Cannot read io.stat")
    now[0] = 86_401.0
    warnings.warn("disk_io", "Cannot read /proc/diskstats")
    assert logged == ["disk_io: Cannot read /proc/diskstats", "project shop: Cannot read io.stat",
                      "disk_io: Cannot read /proc/diskstats"]


def test_shared_returns_one_sampler_per_key() -> None:
    made = []
    def factory():
        made.append(1)
        return Sampler(lambda: reading(0.0))
    key = ("test", object())
    assert shared(key, factory) is shared(key, factory)
    assert len(made) == 1


def test_a_kept_sampler_fills_the_buffer_with_no_viewer_and_never_lingers_out() -> None:
    sampler = Sampler(lambda: reading(0.0), interval=0.01, window=1.0, linger=0.02)
    try:
        sampler.keep_running()
        deadline = time.monotonic() + 2
        while len(sampler._samples) < 5 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert len(sampler._samples) >= 5        # filled without any snapshot()
        time.sleep(0.1)                           # well past the linger
        assert sampler._thread is not None and sampler.threads_started == 1
        first = sampler.snapshot()                # the first read already has history
        assert len(first["samples"]) >= 5 and first["since"] is not None
    finally:
        sampler.stop()


def test_a_kept_sampler_restarts_itself_after_the_backoff() -> None:
    logged = []
    calls = []
    def read():
        calls.append(1)
        if len(calls) == 3:
            raise RuntimeError("parser bug")
        return reading(0.0)
    sampler = Sampler(read, interval=0.01, window=1.0, backoff=0.3,
                      on_failure=lambda message, retry_in: logged.append((message, retry_in)))
    try:
        sampler.keep_running()
        deadline = time.monotonic() + 2
        while sampler._failure is None and time.monotonic() < deadline:
            time.sleep(0.01)
        with pytest.raises(SamplerFailed, match="parser bug"):   # refused in the backoff
            sampler.snapshot()
        failed_seq = sampler._seq
        deadline = time.monotonic() + 3
        while not (sampler._failure is None and sampler._samples) and time.monotonic() < deadline:
            time.sleep(0.01)   # no reader needed: the thread restarts itself
        assert sampler._failure is None and sampler._samples
        assert all(s["seq"] > failed_seq for s in sampler._samples)   # a fresh run's buffer
        assert logged == [("RuntimeError: parser bug", 0.3)] and sampler.threads_started == 1
    finally:
        sampler.stop()


def _wait(condition, timeout=3.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.01)


def test_the_backoff_doubles_on_failures_in_a_row_and_resets_after_a_good_reading() -> None:
    outcomes = iter([False, False, True, True, False])   # then good for ever
    retries = []
    def read():
        if not next(outcomes, True):
            raise RuntimeError("parser bug")
        return reading(0.0)
    sampler = Sampler(read, interval=0.01, window=1.0, backoff=0.05, max_backoff=0.08,
                      on_failure=lambda message, retry_in: retries.append(retry_in))
    try:
        sampler.keep_running()
        _wait(lambda: len(retries) == 3 and sampler._failure is None and len(sampler._samples) >= 2)
        assert retries == [0.05, 0.08, 0.05]   # doubled (capped), then back to the base
    finally:
        sampler.stop()


def test_a_broken_failure_reporter_does_not_end_a_kept_sampler(capsys) -> None:
    calls = []
    def read():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("parser bug")
        return reading(0.0)
    def report(message, retry_in):
        raise OSError("log full")
    sampler = Sampler(read, interval=0.01, window=1.0, backoff=0.05, on_failure=report)
    try:
        sampler.keep_running()
        _wait(lambda: len(sampler._samples) >= 2)
        assert len(sampler._samples) >= 2 and sampler._thread is not None
        err = capsys.readouterr().err
        assert "reporting a failure failed (RuntimeError: parser bug)" in err and "log full" in err
    finally:
        sampler.stop()
