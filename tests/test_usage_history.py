# SPDX-License-Identifier: Apache-2.0
"""The usage history: buckets, CPU and traffic steps, windows and its file."""
from __future__ import annotations

import json

import pytest

from boxmunge.api.actions.usage import USAGE
from boxmunge.api.schema import validate
from boxmunge.host_metrics import UNREADABLE, Missing
from boxmunge.host_metrics.sampler import Sampler
from boxmunge.host_metrics.usage_feed import (
    UsageNotSavedYet, UsageRecorder, UsageUnavailable, cpu_step, keep_recording, traffic_step,
)
from boxmunge.host_metrics.usage_history import UsageHistory
from boxmunge.host_metrics.usage_store import MAX_BYTES, UsageStore
from boxmunge.traffic_shield.caddy_metrics import OTHER_HOST
from boxmunge.domain_index import PRODUCTION, STAGING
from tests.test_host_metrics_sampler import counters, reading, units
from tests.test_traffic_shield_watcher import Sources

T0 = 1797595200.0          # 2026-12-18T12:00:00Z: a whole hour, so buckets start at T0
HOUR, DAY = 3600, 86400


class Wall:
    def __init__(self, now: float = T0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def history(wall: Wall) -> UsageHistory:
    return UsageHistory(wall=wall, since=T0)


# --- CPU and traffic steps --------------------------------------------------

def test_a_cpu_step_is_exact_microseconds_and_busy_time_from_the_jiffy_share() -> None:
    prev = reading(0.0, cpu=(100, 1000, 2), projects={"shop": {"a": counters(cpu=0)}, "blog": {}},
                   staging={"blog": {"s": counters(cpu=0)}})
    cur = reading(2.0, cpu=(600, 2000, 2),
                  projects={"shop": {"a": counters(cpu=1_500_000)}, "blog": {}},
                  staging={"blog": {"s": counters(cpu=250_000)}})
    dt, busy, projects, cpus = cpu_step(prev, cur)
    assert (dt, cpus) == (2.0, 2)
    assert busy == 2_000_000                     # half of 2 CPUs for 2 s
    # A project's staging copy counts apart from it; no containers, no row.
    assert projects == {("shop", PRODUCTION): 1_500_000, ("blog", STAGING): 250_000}


@pytest.mark.parametrize("change", [
    {"cpu": Missing(UNREADABLE)},                                          # box counter unreadable
    {"cpu": (50, 2000, 2)},                                                # box busy went backwards
    {"projects": Missing(UNREADABLE)},                                     # containers not mapped
    {"projects": units({"shop": {"a": counters(cpu=10)}})},                # container counter reset
    {"projects": units({"shop": {"b": counters(cpu=10)}})},                # container started
    {"projects": units({"shop": {"a": counters(cpu=900)}}, {"shop": {"c": counters()}})},  # staging started
    {"projects": units({"shop": {"a": {**counters(), "cpu_usec": Missing(UNREADABLE)}}})},
])
def test_a_step_with_any_untrustworthy_counter_is_left_out_whole(change) -> None:
    prev = reading(0.0, cpu=(100, 1000, 2), projects={"shop": {"a": counters(cpu=500)}})
    cur = {**reading(2.0, cpu=(600, 2000, 2), projects={"shop": {"a": counters(cpu=900)}}), **change}
    assert cpu_step(prev, cur) is None


def test_traffic_steps_go_to_the_project_listing_the_host_boxmunge_or_the_rest() -> None:
    step = lambda requests, sent: (requests, requests, 0, 0, 0, sent)  # noqa: E731
    projects, ours, other = traffic_step(
        {"shop.example.com": step(5, 500), "www.shop.example.com": step(1, 10),
         OTHER_HOST: step(3, 30), "ui.example.com": step(2, 20), "staging.shop.example.com": step(4, 40)},
        {("shop", PRODUCTION): ["shop.example.com", "www.shop.example.com"],
         ("shop", STAGING): ["staging.shop.example.com"], ("blog", PRODUCTION): ["blog.example.com"]},
        frozenset({"ui.example.com", "auth.example.com"}))
    assert projects == {("shop", PRODUCTION): (6, 510), ("shop", STAGING): (4, 40)}
    assert ours == (2, 20) and other == (3, 30)


# --- buckets and windows ------------------------------------------------------

def test_steps_sum_into_both_tiers_and_each_window_reads_its_own() -> None:
    wall = Wall()
    h = history(wall)
    for _ in range(3):                                   # 3 steps over the first 10 min
        h.record_cpu(2.0, 4_000_000, {("shop", PRODUCTION): 1_000_000, ("blog", PRODUCTION): 500_000}, 4)
        h.record_traffic(10.0, {("shop", PRODUCTION): (7, 700)}, (2, 60), (1, 5))
        wall.now += 200
    data = h.report("24h")
    assert validate(USAGE, data) == []
    assert data["cpu"] == {"projects": [{"project": "blog", "env": "production", "cpu_seconds": 1.5},
                                        {"project": "shop", "env": "production", "cpu_seconds": 3.0}],
                           "other_seconds": 7.5, "total_busy_seconds": 12.0, "cpus": 4, "covered_s": 6}
    assert data["traffic"] == {"projects": [{"project": "blog", "env": "production", "requests": 0, "bytes_out": 0},
                                            {"project": "shop", "env": "production", "requests": 21, "bytes_out": 2100}],
                               "platform_requests": 6, "platform_bytes_out": 180,
                               "other_requests": 3, "other_bytes_out": 15, "covered_s": 30}
    assert data["covered_s"] == 30 and data["since"] == "2026-12-18T12:00:00Z"
    assert len(h._tiers["fine"]) == 2 and len(h._tiers["coarse"]) == 1
    assert h.report("7d")["cpu"] == data["cpu"] == h.report("30d")["cpu"]


def test_old_steps_leave_the_short_windows_and_age_out_of_each_tier() -> None:
    wall = Wall()
    h = history(wall)
    h.record_cpu(2.0, 1_000_000, {("shop", PRODUCTION): 1_000_000}, 2)
    wall.now += 2 * DAY
    h.record_cpu(2.0, 3_000_000, {("blog", PRODUCTION): 2_000_000}, 2)
    assert [r["project"] for r in h.report("24h")["cpu"]["projects"]] == ["blog"]
    assert h.report("7d")["cpu"]["total_busy_seconds"] == 4.0
    assert list(h._tiers["fine"]) == [int(T0 + 2 * DAY)]     # the day-old 5 min bucket is gone
    wall.now += 29 * DAY
    h.record_cpu(2.0, 0, {}, 2)
    assert h.report("30d")["cpu"]["total_busy_seconds"] == 3.0   # the first step is past 30 d
    assert len(h._tiers["coarse"]) == 2


def test_other_never_goes_negative_from_read_jitter() -> None:
    h = history(Wall())
    h.record_cpu(2.0, 999_000, {("shop", PRODUCTION): 1_000_000}, 1)
    assert h.report("24h")["cpu"]["other_seconds"] == 0.0


# --- the file -----------------------------------------------------------------

def store(tmp_path, reports, wall=None):
    return UsageStore(tmp_path / "usage-history.json", report=reports.append, wall=wall or Wall())


def recorder_at(tmp_path, reports, wall, **options) -> UsageRecorder:
    recorder = UsageRecorder(store(tmp_path, reports, wall), wall=wall, **options)
    recorder.start()
    return recorder


GOOD = {"format": 2, "since": T0, "cpus": None, "fine": [], "coarse": []}


def test_the_history_round_trips_through_its_file(tmp_path) -> None:
    wall, reports = Wall(), []
    recorder = recorder_at(tmp_path, reports, wall)
    assert recorder.history.since == T0
    recorder.history.record_cpu(2.0, 2_000_000, {("shop", PRODUCTION): 1_000_000}, 2)
    recorder.history.record_traffic(10.0, {("shop", PRODUCTION): (4, 400)}, (2, 2), (1, 1))
    recorder.flush()
    path = tmp_path / "usage-history.json"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    wall.now += HOUR
    again = recorder_at(tmp_path, reports, wall)
    assert again.history.since == T0 and again.history.cpus == 2
    assert again.report("24h") == recorder.report("24h")
    assert reports == []


def test_a_format_1_file_loads_with_its_platform_traffic_still_in_other(tmp_path) -> None:
    path, reports, wall = tmp_path / "usage-history.json", [], Wall(T0 + 600)
    path.write_text(json.dumps({"format": 1, "since": T0, "cpus": 2, "coarse": [], "fine": [
        [int(T0), 10.0, 4_000_000, 10.0, 3, 30, [["shop", "production", 1_000_000, 5, 50]]]]}))
    path.chmod(0o600)
    recorder = recorder_at(tmp_path, reports, wall)
    traffic = recorder.report("24h")["traffic"]
    assert reports == [] and recorder.history.since == T0
    assert (traffic["platform_requests"], traffic["other_requests"], traffic["projects"][0]["requests"]) == (0, 3, 5)
    recorder.flush()
    assert json.loads(path.read_text())["format"] == 2


def test_a_process_that_does_not_record_never_writes(tmp_path) -> None:
    reader = UsageRecorder(store(tmp_path, []), wall=Wall())
    reader.flush()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("content", [
    b"{not json", b'{"format": 2}', b"[]", b"[" * 100_000 + b"]" * 100_000,
    json.dumps({"format": 1, "since": T0, "cpus": 2, "fine": [[1, 0, 0, 0, 0, 0, {}]], "coarse": []}).encode(),
    json.dumps({"format": 1, "since": T0, "cpus": 2, "fine": [], "coarse": [
        [int(T0), 1.0, -5, 0.0, 0, 0, {}]]}).encode(),
    json.dumps({"format": 1, "since": "yesterday", "cpus": 2, "fine": [], "coarse": []}).encode(),
    json.dumps({"format": True, "since": T0, "cpus": 2, "fine": [], "coarse": []}).encode(),
    json.dumps({"format": 2.0, "since": T0, "cpus": 2, "fine": [], "coarse": []}).encode(),
    json.dumps({"format": 1, "since": T0, "cpus": 2, "coarse": [], "fine": [
        [int(T0), 1.0, 0, 1.0, 0, 0, [], 0, 0]]}).encode(),
    json.dumps({"format": 2, "since": T0, "cpus": 2, "coarse": [], "fine": [
        [int(T0), 1.0, 0, 1.0, 0, 0, []]]}).encode(),
], ids=["not-json", "format", "list", "deep", "start", "negative", "since", "format-true", "format-float",
        "v1-nine-wide", "v2-seven-wide"])
def test_an_unusable_file_is_moved_aside_by_the_recorder_and_the_history_starts_afresh(tmp_path, content) -> None:
    path, reports, wall = tmp_path / "usage-history.json", [], Wall(T0 + DAY)
    path.write_bytes(content)
    path.chmod(0o600)
    recorder = recorder_at(tmp_path, reports, wall)
    assert recorder.history.since == T0 + DAY                     # readers see how little is covered
    assert not path.exists()
    (aside,) = tmp_path.glob(f"usage-history.json.corrupt-{int(T0 + DAY)}-*")
    assert aside.read_bytes() == content
    assert len(reports) == 1 and f"moved it to {aside.name}" in reports[0]


def test_two_set_asides_in_one_second_keep_both_files(tmp_path) -> None:
    path, wall = tmp_path / "usage-history.json", Wall()
    for content in (b"one", b"two"):
        path.write_bytes(content)
        path.chmod(0o600)
        recorder_at(tmp_path, [], wall)
    assert sorted(p.read_bytes() for p in tmp_path.glob("usage-history.json.corrupt-*")) == [b"one", b"two"]


def test_a_busy_open_is_not_unreadable_and_nothing_is_set_aside(tmp_path, monkeypatch) -> None:
    import errno
    from boxmunge.host_metrics import usage_store
    from boxmunge.host_metrics.usage_store import UsageBusy
    path = tmp_path / "usage-history.json"
    path.write_text(json.dumps(GOOD))
    path.chmod(0o600)

    def churning(*args, **kwargs):
        raise OSError(errno.EAGAIN, "was replaced")
    monkeypatch.setattr(usage_store, "open_regular_nofollow", churning)
    store = UsageStore(path, report=lambda text: None)
    with pytest.raises(UsageBusy):
        store.load(lambda doc: doc)
    assert path.exists() and not list(tmp_path.glob("*.corrupt-*"))


def test_a_busy_open_is_retried_once(tmp_path, monkeypatch) -> None:
    import errno
    from boxmunge.host_metrics import usage_store
    path = tmp_path / "usage-history.json"
    path.write_text(json.dumps(GOOD))
    path.chmod(0o600)
    real, calls = usage_store.open_regular_nofollow, []

    def once_busy(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise OSError(errno.EAGAIN, "was replaced")
        return real(*args, **kwargs)
    monkeypatch.setattr(usage_store, "open_regular_nofollow", once_busy)
    assert UsageStore(path, report=lambda text: None).load(lambda doc: doc) == GOOD
    assert len(calls) == 2


def test_a_file_others_can_write_is_not_trusted(tmp_path) -> None:
    path, reports = tmp_path / "usage-history.json", []
    path.write_text(json.dumps(GOOD))
    path.chmod(0o666)
    recorder_at(tmp_path, reports, Wall())
    assert not path.exists() and "is not trusted" in reports[0]


def test_a_linked_file_is_refused_not_followed(tmp_path) -> None:
    target, reports = tmp_path / "elsewhere.json", []
    target.write_text("{}")
    (tmp_path / "usage-history.json").symlink_to(target)
    recorder_at(tmp_path, reports, Wall())
    assert target.read_text() == "{}" and "cannot be opened" in reports[0]


# --- reading in a process that does not record ----------------------------------

def test_a_reader_sees_each_later_write_by_the_recorder(tmp_path) -> None:
    wall = Wall()
    writer = recorder_at(tmp_path, [], wall)
    reader = UsageRecorder(store(tmp_path, []), wall=wall)
    with pytest.raises(UsageNotSavedYet, match="no usage history saved"):
        reader.report("24h")
    writer.history.record_cpu(2.0, 2_000_000, {("shop", PRODUCTION): 1_000_000}, 2)
    writer.flush()
    assert reader.report("24h")["cpu"]["total_busy_seconds"] == 2.0
    writer.history.record_cpu(2.0, 2_000_000, {("shop", PRODUCTION): 1_000_000}, 2)
    assert reader.report("24h")["cpu"]["total_busy_seconds"] == 2.0   # not saved yet
    writer.flush()
    assert reader.report("24h") == writer.report("24h")
    assert reader.report("24h")["cpu"]["total_busy_seconds"] == 4.0


def test_a_reader_rereads_only_when_the_file_changes(tmp_path, monkeypatch) -> None:
    wall = Wall()
    writer = recorder_at(tmp_path, [], wall)
    writer.flush()
    s = store(tmp_path, [])
    reads = []
    real = s.read
    monkeypatch.setattr(s, "read", lambda parse: reads.append(1) or real(parse))
    reader = UsageRecorder(s, wall=wall)
    for _ in range(3):
        reader.report("7d")
    assert len(reads) == 1


@pytest.mark.parametrize("problem", ["garbage", "untrusted", "link"])
def test_a_reader_never_moves_a_file_and_says_it_cannot_read_it(tmp_path, problem) -> None:
    path, reports, logged = tmp_path / "usage-history.json", [], []
    if problem == "link":
        (tmp_path / "elsewhere.json").write_text(json.dumps(GOOD))
        path.symlink_to(tmp_path / "elsewhere.json")
    else:
        path.write_text("{not json" if problem == "garbage" else json.dumps(GOOD))
        path.chmod(0o600 if problem == "garbage" else 0o666)
    before = sorted(p.name for p in tmp_path.iterdir())
    reader = UsageRecorder(store(tmp_path, reports), wall=Wall(), log=logged.append)
    for _ in range(2):
        with pytest.raises(UsageUnavailable):
            reader.report("24h")
    assert sorted(p.name for p in tmp_path.iterdir()) == before and reports == []
    assert len(logged) == 1 and "cannot be read here" in logged[0]     # once a day, not per read


def test_an_oversized_document_is_not_written_and_says_why(tmp_path, monkeypatch) -> None:
    from boxmunge.host_metrics import usage_store
    monkeypatch.setattr(usage_store, "MAX_BYTES", 10)
    reports = []
    assert not store(tmp_path, reports).save({"format": 1, "padding": "x" * 20})
    assert "over the 10 byte limit" in reports[0] and MAX_BYTES > 10
    assert not (tmp_path / "usage-history.json").exists()


def test_a_failed_save_is_logged_and_recording_carries_on(tmp_path) -> None:
    reports = []
    blocked = tmp_path / "state"
    blocked.write_text("a file where the directory should be")
    s = UsageStore(blocked / "usage-history.json", report=reports.append)
    assert not s.save({"format": 1}) and "not saved" in reports[0]


def test_recording_flushes_every_few_minutes(tmp_path) -> None:
    wall, reports = Wall(), []
    recorder = recorder_at(tmp_path, reports, wall, flush_every=300)
    path = tmp_path / "usage-history.json"
    prev = reading(0.0, cpu=(0, 1000, 1), projects={"shop": {"a": counters(cpu=0)}})
    cur = reading(2.0, cpu=(500, 2000, 1), projects={"shop": {"a": counters(cpu=400_000)}})
    recorder.on_reading(prev, cur)
    assert not path.exists()
    wall.now += 300
    recorder.on_reading(prev, cur)
    saved = json.loads(path.read_text())                         # both steps: one hour bucket
    assert saved["coarse"][0][2] == 2 * 1_000_000 and saved["coarse"][0][6] == [["shop", "production", 800_000, 0, 0]]
    assert len(saved["fine"]) == 2


# --- the feeds ------------------------------------------------------------------

def test_the_sampler_hands_each_pair_of_readings_to_its_listener() -> None:
    readings = iter([reading(0.0, projects={"shop": {"a": counters(cpu=0)}}),
                     reading(2.0, cpu=(300, 2000, 2), projects={"shop": {"a": counters(cpu=100)}})])
    sampler = Sampler(lambda: next(readings), wall=lambda: "2026-12-18T10:00:00Z", epoch=0)
    heard = []
    sampler.listen(lambda prev, cur: heard.append((prev["cpu"], cur["cpu"])))
    sampler.tick()
    sampler.tick()
    assert heard == [((100, 1000, 2), (300, 2000, 2))]


def test_the_watcher_hands_each_mapped_step_to_its_listener() -> None:
    from boxmunge.traffic_shield.watcher import Watcher
    clock, sources, heard = [0.0], Sources(), []
    w = Watcher(sources, clock=lambda: clock[0], wall=lambda: T0 + clock[0])
    w._listener = lambda dt, steps, mapped, platform: heard.append((dt, sorted(steps), sorted(mapped), platform))
    for _ in range(3):
        w.tick()
        clock[0] += 10.0
    assert heard == [(10.0, ["_other", "shop.example.com", "staging.shop.example.com"],
                      [("blog", PRODUCTION), ("shop", PRODUCTION), ("shop", STAGING)], frozenset())] * 2


def test_keep_recording_wires_both_feeds_and_marks_the_writer(tmp_path) -> None:
    calls = []
    sampler = type("S", (), {"listen": lambda s, f: calls.append("listen"),
                             "keep_running": lambda s: calls.append("sample")})()
    watcher = type("W", (), {"keep_running": lambda s, f: calls.append("watch")})()
    recorder = UsageRecorder(store(tmp_path, []), wall=Wall())
    keep_recording(recorder, sampler, watcher)
    assert recorder.recording and recorder.history is not None
    assert calls == ["listen", "sample", "watch"]


def test_a_kept_watcher_restarts_afresh_after_a_failure() -> None:
    import threading
    from boxmunge.traffic_shield.watcher import Watcher

    class Flaky(Sources):
        failed = False

        def scrape(self):
            if not Flaky.failed:
                Flaky.failed = True
                raise RuntimeError("boom")
            return super().scrape()
    failures, steps = [], threading.Event()
    w = Watcher(Flaky(), step=0.01, backoff=0.05, on_failure=failures.append)
    w.keep_running(lambda dt, s, m, p: steps.set())
    try:
        assert steps.wait(3.0)
        assert failures == ["RuntimeError: boom"] and w.threads_started == 1
    finally:
        w.stop()
