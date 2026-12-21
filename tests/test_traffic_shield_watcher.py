# SPDX-License-Identifier: Apache-2.0
"""The traffic watcher: one thread, demand-driven, shield read only while watched."""
import json
import threading
from pathlib import Path

import pytest

from boxmunge.api.actions.traffic import SHIELD, TRAFFIC
from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.schema import validate
from boxmunge.api.security_views import shield_view
from boxmunge.domain_index import PRODUCTION, STAGING
from boxmunge.host_metrics.sampler import SamplerFailed
from boxmunge.traffic_shield import NO_CROWDSEC, NOT_ENABLED, NOT_MAPPED, PENDING, Missing, crowdsec
from boxmunge.traffic_shield.caddy_metrics import HostCounters, Scrape
from boxmunge.traffic_shield.watcher import SHIELD_LINGER, LiveSources, Watcher
from tests.test_manifest import MINIMAL_MANIFEST

FIXTURES = Path(__file__).parent / "fixtures" / "traffic_shield"
FIREWALL_SECTION = {
    "as_of": "2026-12-18T12:00:00Z", "unavailable": [],
    "ufw": {"packets_5m": 12, "bytes_5m": 720, "interval_s": 300, "per_min": 2.4,
            "packets_24h": 900, "bytes_24h": 54000, "covered_s": 86400},
    "crowdsec": {"packets_5m": 5, "bytes_5m": 300, "interval_s": 300, "per_min": 1.0,
                 "packets_24h": 400, "bytes_24h": 24000, "covered_s": 86400},
    "detail": {"as_of": "2026-12-18T12:00:00Z", "unavailable": [{"source": "bans", "reason": "CrowdSec not installed"}],
               "ports": {"logged": 3, "unparsed": 0, "top": [{"proto": "TCP", "port": 23, "count": 3}]}, "bans": None}}


def test_live_sources_find_the_socket_once_and_again_only_a_minute_after_a_failure(paths, monkeypatch):
    from boxmunge.traffic_shield import caddy_metrics
    clock, located, answers, warned = [0.0], [], [], []
    monkeypatch.setattr(caddy_metrics, "locate", lambda: located.append(1) or Path("/x/metrics.sock"))
    monkeypatch.setattr(caddy_metrics, "scrape", lambda path: answers.pop(0))
    live = LiveSources(paths, warn=lambda key, detail: warned.append((key, detail)), clock=lambda: clock[0])
    good = Scrape(1.0, {})
    gone = Missing(NOT_ENABLED, "/x/metrics.sock does not exist")
    answers.extend([good, gone, gone, good])
    for _ in range(3):                                              # t = 0, 10, 20
        live.scrape()
        clock[0] += 10.0
    assert len(located) == 1                                        # failing, but within the minute
    assert warned == [("caddy metrics", "/x/metrics.sock does not exist")] * 2
    clock[0] += 50.0
    assert live.scrape() is good and len(located) == 2


def test_live_sources_map_projects_by_manifest_hosts(paths):
    (paths.state / "projects.txt").write_text("tiny\nnewapp\n")
    paths.project_dir("tiny").mkdir(parents=True)
    paths.project_manifest("tiny").write_text(MINIMAL_MANIFEST.replace(
        "  - tiny.example.com\n", "  - tiny.example.com\n  - www.tiny.example.com\n"))
    assert LiveSources(paths, warn=lambda *a: None).projects() == {
        ("tiny", PRODUCTION): ["tiny.example.com", "www.tiny.example.com"]}     # newapp: no manifest yet


def test_live_sources_map_each_plugin_ui_host_to_its_plugin_project(paths, monkeypatch):
    from types import SimpleNamespace
    from boxmunge import plugin_store
    (paths.state / "projects.txt").write_text("dashboard\n")
    monkeypatch.setattr(plugin_store, "installed", lambda p: {
        "dashboard": SimpleNamespace(host="UI.Box.example.com."), "gone": SimpleNamespace(host="old.example.com")})
    assert LiveSources(paths, warn=lambda *a: None).projects() == {("dashboard", PRODUCTION): ["ui.box.example.com"]}


def test_unreadable_plugin_registrations_are_warned_and_their_hosts_count_box_wide(paths, monkeypatch):
    from boxmunge import plugin_store
    from boxmunge.state import StateError
    warned = []

    def unreadable(p):
        raise StateError("Cannot read plugin registrations")
    (paths.state / "projects.txt").write_text("dashboard\n")
    monkeypatch.setattr(plugin_store, "installed", unreadable)
    assert LiveSources(paths, warn=lambda key, detail: warned.append((key, detail))).projects() == {}
    assert warned == [("plugin hosts", "plugin UI hosts unknown, counted box-wide only: Cannot read plugin registrations")]


def test_live_sources_name_the_sign_in_host_as_boxmunges_own(paths, monkeypatch):
    from boxmunge import ui_config
    from boxmunge.state import StateError
    warned = []
    live = LiveSources(paths, warn=lambda key, detail: warned.append(key))
    assert live.platform_hosts() == frozenset()                              # no UI set up
    monkeypatch.setattr(ui_config, "configured", lambda p: True)
    monkeypatch.setattr(ui_config, "read", lambda p: {"version": 1, "auth_host": "auth.box.example.com"})
    assert live.platform_hosts() == frozenset({"auth.box.example.com"}) and warned == []

    def unreadable(p):
        raise StateError("Cannot read UI configuration")
    monkeypatch.setattr(ui_config, "read", unreadable)
    assert live.platform_hosts() == frozenset() and warned == ["sign-in host"]


def test_live_sources_map_a_running_staging_site_to_its_projects_staging(paths):
    from boxmunge.staged_release import release_dir, slot_dir
    (paths.state / "projects.txt").write_text("tiny\n")
    paths.project_dir("tiny").mkdir(parents=True)
    paths.project_manifest("tiny").write_text(MINIMAL_MANIFEST)
    staged = release_dir(slot_dir(paths, "tiny"))
    staged.mkdir(parents=True)
    (staged / "manifest.yml").write_text(MINIMAL_MANIFEST.replace("  - tiny.example.com\n", "  - Beta.Tiny.example.com.\n"))
    paths.caddy_sites.mkdir(parents=True, exist_ok=True)
    paths.project_staging_caddy_site("tiny").write_text("staging site\n")
    assert LiveSources(paths, warn=lambda *a: None).projects() == {
        ("tiny", PRODUCTION): ["tiny.example.com"], ("tiny", STAGING): ["staging.beta.tiny.example.com"]}


class Sources:
    def __init__(self):
        self.count = 0
        self.scrape_result = None
        self.shield_reads = 0
        self.mapping = {("shop", PRODUCTION): ["shop.example.com", "www.shop.example.com"],
                        ("shop", STAGING): ["staging.shop.example.com"], ("blog", PRODUCTION): ["blog.example.com"]}
        self.platform = frozenset()

    def scrape(self):
        if self.scrape_result is not None:
            return self.scrape_result
        self.count += 7
        c = self.count
        return Scrape(1.0, {
            "shop.example.com": HostCounters(c, [c - 2, 0, 1, 1], 1000 * c, [c] * 11),
            "www.shop.example.com": HostCounters(1, [1, 0, 0, 0], 10, [1] * 11),
            "ui.example.com": HostCounters(c, [c, 0, 0, 0], 50, [c] * 11),
            "staging.shop.example.com": HostCounters(2 * c, [2 * c, 0, 0, 0], 5, [2 * c] * 11),
        })

    def projects(self):
        return self.mapping

    def platform_hosts(self):
        return self.platform

    def shield(self, now):
        self.shield_reads += 1
        return {"bans": crowdsec.parse_alerts((FIXTURES / "cscli-decisions.json").read_text()),
                "alerts": crowdsec.parse_alerts((FIXTURES / "cscli-alerts-24h.json").read_text()),
                "passkeys": {"count": 3, "since": now - 86400}, "firewall": FIREWALL_SECTION}


def watcher(sources, clock):
    w = Watcher(sources, clock=lambda: clock[0], wall=lambda: 1797600000.0 + clock[0])
    w._thread = object()   # a running watcher: reads never start a thread here
    return w


def test_traffic_groups_hosts_by_project_and_matches_its_schema():
    clock, sources = [0.0], Sources()
    w = watcher(sources, clock)
    for _ in range(4):
        w.tick()
        clock[0] += 10.0
    data = w.traffic()
    assert validate(TRAFFIC, data) == []
    fifteen = data["windows"][0]
    assert fifteen["window"] == "15m" and fifteen["box"]["covered_s"] == 30
    shop = next(row for row in fifteen["projects"] if row["project"] == "shop")
    assert shop["requests"] == 21 and shop["status"] == {"2xx": 21, "3xx": 0, "4xx": 0, "5xx": 0}
    # Its staging site counts apart, never folded into production or the box's other.
    assert shop["staging"]["requests"] == 42 and shop["staging"]["covered_s"] == 30
    assert fifteen["box"]["requests"] == 84                         # the UI host counts box-wide only
    assert set(w._history.window(900, 1797600000.0 + clock[0])[0]) == {
        "shop.example.com", "staging.shop.example.com", "_other"}
    blog = next(row for row in fifteen["projects"] if row["project"] == "blog")
    assert blog["requests"] == 0 and blog["staging"] is None
    assert len(fifteen["series"]) == 3 and data["unavailable"] == []


def test_a_host_outside_every_project_is_warned_about_not_dropped():
    clock, sources, warned = [0.0], Sources(), []
    w = Watcher(sources, clock=lambda: clock[0], wall=lambda: 1797600000.0 + clock[0],
                warn=lambda key, detail: warned.append(key))
    w._thread = object()
    for _ in range(3):
        w.tick()
        clock[0] += 10.0
    assert warned == ["traffic host ui.example.com"] * 2        # DailyWarnings keeps it to one a day
    assert w.traffic()["windows"][0]["box"]["requests"] == 56


def test_boxmunge_own_hosts_keep_their_row_and_are_not_warned_about():
    clock, sources, warned, heard = [0.0], Sources(), [], []
    sources.platform = frozenset({"ui.example.com"})
    w = Watcher(sources, clock=lambda: clock[0], wall=lambda: 1797600000.0 + clock[0],
                warn=lambda key, detail: warned.append(key))
    w._thread = object()
    w._listener = lambda dt, steps, mapped, platform: heard.append((sorted(steps), platform))
    for _ in range(3):
        w.tick()
        clock[0] += 10.0
    assert warned == []
    assert heard == [(["shop.example.com", "staging.shop.example.com", "ui.example.com"], frozenset({"ui.example.com"}))] * 2
    assert w.traffic()["windows"][0]["box"]["requests"] == 56


def test_before_two_scrapes_traffic_is_pending_and_null():
    clock, sources = [0.0], Sources()
    w = watcher(sources, clock)
    data = w.traffic()
    assert data["unavailable"] == [{"source": "caddy", "reason": PENDING},
                                   {"source": "projects", "reason": PENDING}]
    assert data["windows"][0]["box"]["requests"] is None
    w.tick()
    assert w.traffic()["windows"][0]["box"]["requests"] is None   # one reading is no interval


def test_unreadable_caddy_and_unmapped_projects_say_why():
    clock, sources = [0.0], Sources()
    sources.scrape_result = Missing(NOT_ENABLED, "/var/lib/docker/... does not exist")
    sources.mapping = Missing(NOT_MAPPED, "registry line 3")
    w = watcher(sources, clock)
    w.tick()
    data = w.traffic()
    assert {"source": "caddy", "reason": NOT_ENABLED} in data["unavailable"]
    assert {"source": "projects", "reason": NOT_MAPPED} in data["unavailable"]
    assert "docker" not in json.dumps(data) and data["windows"][0]["projects"] == []


def test_shield_is_read_only_while_watched_and_matches_its_schema():
    clock, sources = [0.0], Sources()
    w = watcher(sources, clock)
    w.tick()
    assert sources.shield_reads == 0                                   # nobody asked yet
    first = w.shield()
    assert first["checked_at"] is None and {u["reason"] for u in first["unavailable"]} == {PENDING}
    assert validate(SHIELD, first) == [] and {u["reason"] for u in first["firewall"]["unavailable"]} == {PENDING}
    w.tick()
    data = w.shield()
    assert validate(SHIELD, data) == [] and sources.shield_reads == 1
    assert data["bans"] == {"active": 2, "new_24h": 3, "alerts_24h": 4, "capped": False}
    assert data["passkey_failures"]["count_24h"] == 3
    assert data["firewall"] == FIREWALL_SECTION
    assert "203.0.113" not in json.dumps(data)
    clock[0] += 30.0
    w.tick()
    assert sources.shield_reads == 1                                   # within the minute: cached
    clock[0] += 31.0
    w.tick()
    assert sources.shield_reads == 2
    clock[0] += SHIELD_LINGER + 1
    w.tick()
    assert sources.shield_reads == 2                                   # unwatched: CrowdSec left alone


def test_shield_detail_lists_addresses_for_the_security_view_only():
    clock, sources = [0.0], Sources()
    w = watcher(sources, clock)
    w.shield()
    w.tick()
    detail = w.shield(detail=True)
    assert detail["bans"][0]["value"] == "203.0.113.7" and detail["alerts_24h"][0]["country"] == "NL"
    assert [u["source"] for u in detail["unavailable"]] == []


def test_a_missing_crowdsec_is_a_reason_per_source():
    clock, sources = [0.0], Sources()
    sources.shield = lambda now: {"bans": Missing(NO_CROWDSEC), "alerts": Missing(NO_CROWDSEC),
                                  "passkeys": {"count": 0, "since": now}, "firewall": FIREWALL_SECTION}
    w = watcher(sources, clock)
    w.shield()
    w.tick()
    data = w.shield()
    assert data["bans"] == {"active": None, "new_24h": None, "alerts_24h": None, "capped": False}
    assert data["passkey_failures"]["count_24h"] == 0
    assert {(u["source"], u["reason"]) for u in data["unavailable"]} == {
        ("bans", NO_CROWDSEC), ("alerts", NO_CROWDSEC)}


def test_one_thread_for_many_readers_and_a_crash_is_reported_then_restarted():
    clock = [0.0]
    release, reported = threading.Event(), threading.Event()

    class Broken(Sources):
        def scrape(self):
            assert release.wait(30)
            raise RuntimeError("bug")
    failures = []

    def on_failure(message):
        failures.append(message)
        reported.set()  # the watcher has already cleared its thread
    w = Watcher(Broken(), clock=lambda: clock[0], on_failure=on_failure, backoff=30.0)
    w.traffic()
    w.traffic()
    assert w.threads_started == 1
    release.set()
    assert reported.wait(30)
    assert failures == ["RuntimeError: bug"]
    with pytest.raises(SamplerFailed):
        w.traffic()
    with pytest.raises(ActionError) as failed:
        shield_view(type("Host", (), {"shield": lambda self, detail: w.shield(detail=detail)})())
    assert failed.value.code is ErrorCode.FAILED
    clock[0] += 31.0
    w.traffic()
    assert w.threads_started == 2
    w.stop()


def test_a_failing_failure_log_still_leaves_the_watcher_restartable():
    clock, done = [0.0], threading.Event()

    class Broken(Sources):
        def scrape(self):
            raise RuntimeError("bug")

    def log(message):
        done.set()
        raise OSError("log disk full")
    w = Watcher(Broken(), clock=lambda: clock[0], on_failure=log, backoff=30.0)
    w.traffic()
    assert done.wait(5)
    for _ in range(100):
        if w._thread is None:
            break
        threading.Event().wait(0.02)
    with pytest.raises(SamplerFailed):
        w.traffic()
    w.stop()
