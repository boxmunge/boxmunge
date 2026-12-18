# SPDX-License-Identifier: Apache-2.0
"""traffic_shield's parsers and readers, against real and recorded outputs."""
import json
import shutil
import socket
import sys
import threading
from pathlib import Path

import pytest

from boxmunge.traffic_shield import (
    NO_CROWDSEC, NOT_ENABLED, TOO_LARGE, UNEXPECTED, UNREADABLE, Missing, caddy_metrics, crowdsec,
)
from boxmunge.traffic_shield.caddy_metrics import HostCounters, Scrape, parse_metrics, socket_path
from boxmunge.traffic_shield.passkey_failures import PasskeyFailures
from boxmunge.traffic_shield.traffic import TrafficHistory, quantile, summary

FIXTURES = Path(__file__).parent / "fixtures" / "traffic_shield"
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="O_PATH and /proc/self/fd")


# ---------- Caddy metrics ----------

def test_caddy_2_11_output_parses_per_host_and_skips_the_metrics_site():
    scrape = parse_metrics((FIXTURES / "caddy-2.11.9-metrics.txt").read_text())
    assert scrape.reload == pytest.approx(1797624888.609122)
    assert set(scrape.hosts) == {"shop.test", "www.shop.test", "blog.test"}
    shop = scrape.hosts["shop.test"]
    assert (shop.requests, shop.classes, shop.bytes_out) == (4, [4, 0, 0, 0], 9)
    assert shop.buckets == [4] * 11
    assert scrape.hosts["blog.test"].classes == [0, 0, 1, 0]


def test_metrics_without_a_host_label_are_refused():
    line = 'caddy_http_request_duration_seconds_count{code="200",handler="subroute",method="GET",server="srv0"} 3'
    with pytest.raises(ValueError, match="per_host"):
        parse_metrics(line)


def test_a_1xx_or_odd_code_counts_as_a_request_but_in_no_class():
    text = ('caddy_http_request_duration_seconds_count{code="101",host="a.example",method="GET"} 2\n'
            'caddy_http_request_duration_seconds_count{code="0",host="a.example",method="GET"} 1\n')
    host = parse_metrics(text).hosts["a.example"]
    assert host.requests == 3 and host.classes == [0, 0, 0, 0]


def test_socket_path_comes_from_caddys_mounts():
    mounts = json.dumps([{"Destination": "/data", "Source": "/var/lib/docker/volumes/caddy_caddy_data/_data"},
                         {"Destination": "/config",
                          "Source": "/var/lib/docker/100000.100000/volumes/caddy_caddy_config/_data"}])
    assert socket_path(mounts) == Path(
        "/var/lib/docker/100000.100000/volumes/caddy_caddy_config/_data/boxmunge-metrics.sock")
    with pytest.raises(LookupError):
        socket_path(json.dumps([{"Destination": "/data", "Source": "/x"}]))
    for odd in ('{"Destination": "/config"}', '["/config"]'):
        with pytest.raises(ValueError):
            socket_path(odd)


def test_dockers_own_no_such_object_reaches_the_fresh_install_check(monkeypatch):
    """docker_run's DockerError ends with docker's stderr (docker 29 prints it lowercase)."""
    import subprocess
    from boxmunge import docker_run
    monkeypatch.setattr(docker_run.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(
        cmd, 1, "", "error: no such object: boxmunge-caddy\n"))
    with pytest.raises(caddy_metrics.NoCaddy):
        caddy_metrics.find_socket()
    monkeypatch.setattr(docker_run.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(
        cmd, 1, "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n"))
    with pytest.raises(docker_run.DockerError):
        caddy_metrics.find_socket()


def test_locate_tells_a_missing_container_from_a_missing_mount(monkeypatch):
    from boxmunge import docker_run

    def absent(*a, **k):
        raise docker_run.DockerError("Error: No such object: boxmunge-caddy")
    monkeypatch.setattr(docker_run, "run", absent)
    with pytest.raises(caddy_metrics.NoCaddy):
        caddy_metrics.find_socket()
    assert caddy_metrics.locate().reason == NOT_ENABLED


@pytest.mark.parametrize("line", [
    'caddy_http_request_duration_seconds_count{code="200",host="a.example"} +Inf',
    'caddy_http_request_duration_seconds_count{code="200",host="a.example"} NaN',
    'caddy_http_request_duration_seconds_count{code="200",host="a.example"}',
    'caddy_config_last_reload_success_timestamp_seconds',
    'caddy_http_request_duration_seconds_bucket{host="a.example",le="fast"} 3',
])
def test_a_malformed_metrics_line_is_unexpected_never_a_crash(monkeypatch, line):
    monkeypatch.setattr(caddy_metrics, "fetch", lambda path: line + "\n")
    assert caddy_metrics.scrape(Path("/x")).reason == UNEXPECTED


def test_locate_says_not_enabled_without_the_volume(monkeypatch):
    from boxmunge import docker_run
    monkeypatch.setattr(docker_run, "run", lambda *a, **k: type("R", (), {"stdout": "[]"})())
    assert caddy_metrics.locate().reason == NOT_ENABLED


@linux_only
def test_fetch_missing_socket_is_not_enabled(tmp_path):
    assert caddy_metrics.fetch(tmp_path / "metrics.sock").reason == NOT_ENABLED


def _serve(path: Path, answer: bytes) -> threading.Thread:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)

    def run():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(answer)
        server.close()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


@linux_only
def test_fetch_reads_the_socket_over_http_1_0(tmp_path):
    body = (FIXTURES / "caddy-2.11.9-metrics.txt").read_bytes()
    _serve(tmp_path / "metrics.sock", b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body)
    scrape = caddy_metrics.scrape(tmp_path / "metrics.sock")
    assert isinstance(scrape, Scrape) and scrape.hosts["shop.test"].requests == 4


@linux_only
def test_fetch_never_follows_a_link_left_in_the_volume(tmp_path):
    target = tmp_path / "elsewhere.sock"
    _serve(target, b"HTTP/1.0 200 OK\r\n\r\n")
    (tmp_path / "metrics.sock").symlink_to(target)
    assert caddy_metrics.fetch(tmp_path / "metrics.sock").reason == UNREADABLE


@linux_only
def test_a_slow_answer_is_cut_off_at_one_overall_deadline(tmp_path):
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(tmp_path / "slow.sock"))
    server.listen(1)

    def trickle():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            for _ in range(40):          # one byte every 0.1 s: each read is quick, the whole is not
                try:
                    conn.sendall(b"x")
                except OSError:
                    return
                threading.Event().wait(0.1)
    threading.Thread(target=trickle, daemon=True).start()
    missing = caddy_metrics.fetch(tmp_path / "slow.sock", timeout=0.5)
    assert missing.reason == UNREADABLE and "within" in missing.detail


@linux_only
def test_fetch_refuses_a_regular_file_and_an_oversized_answer(tmp_path):
    (tmp_path / "file.sock").write_text("x")
    assert caddy_metrics.fetch(tmp_path / "file.sock").reason == UNREADABLE
    _serve(tmp_path / "big.sock", b"HTTP/1.0 200 OK\r\n\r\n" + b"#" * 5000)
    assert caddy_metrics.fetch(tmp_path / "big.sock", limit=1000).reason == TOO_LARGE


# ---------- traffic history ----------

def scrape(reload=1.0, **hosts):
    return Scrape(reload, {h: HostCounters(requests=n, classes=[n, 0, 0, 0], bytes_out=100 * n,
                                           buckets=[n] * 11) for h, n in hosts.items()})


def test_steps_are_growth_since_the_previous_scrape():
    history = TrafficHistory()
    history.add(scrape(a=10), 0.0, 1000.0)
    history.add(scrape(a=15, b=2), 10.0, 1010.0)
    totals, covered = history.window(900, 1010.0)
    assert totals == {"a": [5, 5, 0, 0, 0, 500, *[5] * 11], "b": [2, 2, 0, 0, 0, 200, *[2] * 11]}
    assert covered == 10.0


def test_a_reload_restarts_the_baseline_and_a_failed_scrape_leaves_a_gap_covered_later():
    history = TrafficHistory()
    history.add(scrape(reload=1.0, a=100), 0.0, 1000.0)
    history.add(scrape(reload=2.0, a=3), 10.0, 1010.0)          # Caddy reloaded: 3 new requests
    history.add(Missing(UNREADABLE, "connect refused"), 20.0, 1020.0)
    assert history.unavailable.reason == UNREADABLE
    history.add(scrape(reload=2.0, a=7), 30.0, 1030.0)          # covers the gap: 20 s, 4 requests
    totals, covered = history.window(900, 1030.0)
    assert totals["a"][0] == 7 and covered == 30.0 and history.unavailable is None


def test_counters_going_backwards_without_a_reload_count_what_is_there():
    history = TrafficHistory()
    history.add(scrape(a=50), 0.0, 1000.0)
    history.add(scrape(a=4), 10.0, 1010.0)
    assert history.window(900, 1010.0)[0]["a"][0] == 4


def test_24h_window_uses_minute_buckets_and_series_points():
    history = TrafficHistory()
    history.add(scrape(a=0), 0.0, 0.0)
    for i in range(1, 13):                                      # two minutes of 10 s steps
        history.add(scrape(a=i * 6), i * 10.0, i * 10.0)
    totals, covered = history.window(86400, 120.0)
    assert totals["a"][0] == 72 and covered == 120.0
    points = history.series(86400, 120.0, 3600)
    assert len(points) == 1 and points[0][1] == 120.0
    assert len(history.series(900, 120.0, 10)) == 12


def test_quantiles_interpolate_in_caddys_buckets():
    # 100 requests: 50 within 5 ms, 90 within 10 ms, all within 25 ms.
    buckets = [50, 90, 100, 100, 100, 100, 100, 100, 100, 100, 100]
    assert quantile(0.5, 100, buckets) == pytest.approx(0.005)
    assert quantile(0.95, 100, buckets) == pytest.approx(0.0175)
    assert quantile(0.5, 0, buckets) is None
    assert quantile(0.99, 10, [0] * 11) == 10.0                   # beyond the last bound


def test_a_window_with_no_history_is_null_not_zero():
    empty = summary(None, 0)
    assert empty["requests"] is None and empty["rps"] is None and empty["covered_s"] == 0
    assert set(empty["status"].values()) == {None}
    quiet = summary(None, 60)
    assert quiet["requests"] == 0 and quiet["p50_ms"] is None and quiet["rps"] == 0.0


# ---------- CrowdSec ----------

def test_cscli_outputs_parse_and_aggregate_without_addresses():
    active = crowdsec.parse_alerts((FIXTURES / "cscli-decisions.json").read_text())
    day = crowdsec.parse_alerts((FIXTURES / "cscli-alerts-24h.json").read_text())
    counts = crowdsec.aggregates(active, day)
    assert counts["active"] == 2 and counts["new_24h"] == 3 and counts["alerts_24h"] == 4
    assert counts["scenarios_24h"][0] == {"scenario": "crowdsecurity/ssh-bf",
                                          "label": "SSH password guessing", "alerts": 2}
    assert {s["label"] for s in counts["scenarios_24h"]} >= {"Probing for secret files"}
    text = json.dumps(counts)
    assert "203.0.113" not in text and "NL" not in text and "EXAMPLE-NET" not in text


def test_cscli_null_means_none_and_other_shapes_are_unexpected():
    assert crowdsec.parse_alerts("null") == []
    for bad in ('{"alerts": []}', '[{"decisions": []}]', '[{"scenario": "x", "decisions": {}}]'):
        with pytest.raises(ValueError):
            crowdsec.parse_alerts(bad)


def test_detail_carries_addresses_countries_and_api_timestamps():
    active = crowdsec.parse_alerts((FIXTURES / "cscli-decisions.json").read_text())
    day = crowdsec.parse_alerts((FIXTURES / "cscli-alerts-24h.json").read_text())
    found = crowdsec.detail(active, day)
    ban = found["bans"][0]
    assert ban["value"] == "203.0.113.7" and ban["country"] == "NL" and ban["network"] == "EXAMPLE-NET"
    assert ban["until"] == "2026-12-18T23:02:11.123456Z"
    assert found["bans"][1]["country"] is None
    assert [a["at"] for a in found["alerts_24h"]][:2] == ["2026-12-18T19:02:11Z", "2026-12-18T11:15:42Z"]
    assert crowdsec.detail(Missing(NO_CROWDSEC), Missing(NO_CROWDSEC)) == {"bans": None, "alerts_24h": None}


def test_scenario_labels_are_plain_words():
    assert crowdsec.label("crowdsecurity/http-sensitive-files") == "Probing for secret files"
    assert crowdsec.label("crowdsecurity/CVE-2023-22515") == "Exploit attempt (known flaw)"
    assert crowdsec.label("crowdsecurity/http-new-thing") == "Other web attack"
    assert crowdsec.label("crowdsecurity/ssh-new-thing") == "Other SSH attack"
    assert crowdsec.label("crowdsecurity/odd_thing-here") == "Other attack"
    assert crowdsec.label("manual 'ban' from 'web-01.internal'") == "Manual ban"
    assert crowdsec.scenario_id("manual 'ban' from 'web-01.internal'") == "manual"
    assert crowdsec.scenario_id("lists:firehol_cruzit") == "other"


@pytest.mark.parametrize("free_text", [
    "1.2.3.4/32", "203.0.113.0/24", "2001:db8::/32", "crowdsecurity/1.2.3.4", "crowdsecurity/203",
    "someone/odd_thing-here", "web-01.internal/secret", "crowdsecurity/a/b", "crowdsecurity/",
    "crowdsecurity/x.y", "crowdsecurity/" + "x" * 97, "",
])
def test_free_text_never_passes_as_a_scenario_or_a_label(free_text):
    assert crowdsec.scenario_id(free_text) == "other"
    assert crowdsec.label(free_text) == "Other"


def test_every_label_comes_from_a_fixed_list():
    fixed = set(crowdsec.LABELS.values()) | {"Exploit attempt (known flaw)", "Other SSH attack",
                                               "Other web attack", "Other attack", "Manual ban", "Other"}
    for name in ("crowdsecurity/whatever-attack", "crowdsecurity/ssh-bf", "manual x", "x/y",
                 "crowdsecurity/Vpatch-CVE-2024-1", "crowdsecurity/http-probing"):
        assert crowdsec.label(name) in fixed


def test_cscli_reads_every_ban_and_a_bounded_day_of_alerts():
    assert crowdsec.DECISIONS[crowdsec.DECISIONS.index("-l") + 1] == "0"
    assert crowdsec.ALERTS[crowdsec.ALERTS.index("--since") + 1] == "24h"
    assert crowdsec.ALERTS[crowdsec.ALERTS.index("-l") + 1] == str(crowdsec.ALERTS_LIMIT) != "0"
    day = [{"scenario": "crowdsecurity/ssh-bf", "decisions": []}] * crowdsec.ALERTS_LIMIT
    assert crowdsec.aggregates([], day)["capped"] is True
    assert crowdsec.aggregates([], day[:-1])["capped"] is False


def test_manual_ban_text_never_reaches_observe_reads():
    active = crowdsec.parse_alerts((FIXTURES / "cscli-decisions.json").read_text())
    counts = crowdsec.aggregates(active, active)
    assert {"scenario": "manual", "label": "Manual ban", "alerts": 1} in counts["scenarios_24h"]
    assert "localhost" not in json.dumps(counts)
    assert crowdsec.detail(active, active)["bans"][1]["scenario"] == "manual"


def test_cscli_absent_or_failing_is_a_reason(monkeypatch):
    failing, echoing = shutil.which("false"), shutil.which("echo")
    monkeypatch.setattr(crowdsec.shutil, "which", lambda *a, **k: None)
    assert crowdsec.read(crowdsec.DECISIONS).reason == NO_CROWDSEC
    monkeypatch.setattr(crowdsec.shutil, "which", lambda *a, **k: failing)
    assert crowdsec.read(crowdsec.DECISIONS).reason == UNREADABLE
    monkeypatch.setattr(crowdsec.shutil, "which", lambda *a, **k: echoing)
    assert crowdsec.read(crowdsec.DECISIONS).reason == UNEXPECTED


def test_cscli_output_past_the_budget_is_too_large(monkeypatch, tmp_path):
    noisy = tmp_path / "cscli"
    noisy.write_text("#!/bin/sh\nwhile :; do echo '[{\"scenario\": \"x\"},'; done\n")
    noisy.chmod(0o755)
    monkeypatch.setattr(crowdsec.shutil, "which", lambda *a, **k: str(noisy))
    monkeypatch.setattr(crowdsec, "MAX_BYTES", 1 << 16)
    assert crowdsec.read(crowdsec.DECISIONS).reason == TOO_LARGE


# ---------- failed passkey sign-ins ----------

DAY0 = 1797600000.0


def entry(offset, action="ui.login_complete", outcome="failed"):
    from datetime import datetime, timezone
    ts = datetime.fromtimestamp(DAY0 + offset, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return json.dumps({"ts": ts, "action": action, "outcome": outcome}) + "\n"


def test_failures_are_counted_over_24h_and_tailed(tmp_path):
    log = tmp_path / "apid.jsonl"
    log.write_text(entry(0, "status.get", "succeeded") + entry(10) + entry(20, outcome="succeeded") + entry(30))
    counter = PasskeyFailures(log)
    first = counter.read(DAY0 + 60)
    assert first == {"count": 2, "since": DAY0}   # the log goes back no further
    with open(log, "a") as f:
        f.write(entry(100) + '{"ts": "unfinished')
    assert counter.read(DAY0 + 200)["count"] == 3
    assert counter.read(DAY0 + 86400 + 15)["count"] == 2          # the first failure aged out


def test_a_rotation_seen_while_running_keeps_the_count_whole(tmp_path):
    log = tmp_path / "apid.jsonl"
    log.write_text(entry(10))
    counter = PasskeyFailures(log)
    counter.read(DAY0 + 20)
    log.rename(tmp_path / "apid.jsonl.1")
    log.write_text(entry(30))
    assert counter.read(DAY0 + 40) == {"count": 2, "since": DAY0 + 10}


def test_a_first_pass_over_a_long_log_reads_its_tail_and_says_since_when(tmp_path, monkeypatch):
    from boxmunge.traffic_shield import passkey_failures
    monkeypatch.setattr(passkey_failures, "FIRST_PASS", 200)
    log = tmp_path / "apid.jsonl"
    log.write_text("".join(entry(i * 10) for i in range(20)))
    result = PasskeyFailures(log).read(DAY0 + 300)
    assert result["count"] < 20 and result["since"] > DAY0


def test_an_unreadable_audit_log_is_a_reason(tmp_path):
    assert PasskeyFailures(tmp_path / "absent.jsonl").read(DAY0).reason == UNREADABLE
    log = tmp_path / "apid.jsonl"
    log.write_text('["ui.login_complete"]\n')
    assert PasskeyFailures(log).read(DAY0).reason == UNEXPECTED
