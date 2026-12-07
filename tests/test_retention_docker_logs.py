# SPDX-License-Identifier: Apache-2.0
"""retention.docker_logs: bound and oldest line of Caddy's and containers' json-file logs."""
import json
import os
from datetime import datetime, timedelta, timezone

from boxmunge.paths import BoxPaths
from boxmunge.retention import docker_logs
from boxmunge.retention.docker_logs import ContainerLog

NOW = datetime(2026, 12, 7, tzinfo=timezone.utc)


def _line(day: str) -> bytes:
    return json.dumps({"log": "x\n", "stream": "stdout", "time": f"{day}T10:00:00.5Z"}).encode() + b"\n"


def _container(tmp_path, name, segments, driver="json-file"):
    d = tmp_path / name
    d.mkdir()
    for suffix, data in segments.items():
        (d / f"{name}-json.log{suffix}").write_bytes(data)
    return ContainerLog(name, driver, str(d / f"{name}-json.log"))


def test_oldest_is_the_highest_numbered_segment(tmp_path):
    c = _container(tmp_path, "a", {"": _line("2026-12-06"), ".1": _line("2026-11-20"),
                                   ".2": _line("2026-11-01")})
    assert docker_logs.oldest_in(c) == (datetime(2026, 11, 1, 10, 0, 0, 500000, tzinfo=timezone.utc), "")


def test_blanked_first_line_and_blank_segment(tmp_path):
    blank = b" " * 50 + b"\n"
    c = _container(tmp_path, "a", {"": _line("2026-12-06"), ".1": blank + _line("2026-11-20"),
                                   ".2": blank * 3})
    at, _ = docker_logs.oldest_in(c)
    assert at.day == 20 and at.month == 11


def test_symlinked_oldest_segment_is_refused_not_skipped(tmp_path):
    c = _container(tmp_path, "a", {"": _line("2026-12-06")})
    (tmp_path / "other").write_bytes(_line("2026-01-01"))
    os.symlink(tmp_path / "other", tmp_path / "a" / "a-json.log.1")
    at, note = docker_logs.oldest_in(c)
    assert at is None and "refused" in note


def test_unparseable_first_line_is_reported(tmp_path):
    c = _container(tmp_path, "a", {"": b"garbage\n"})
    at, note = docker_logs.oldest_in(c)
    assert at is None and "no readable 'time'" in note


def test_local_driver_is_reported_not_guessed(tmp_path):
    assert docker_logs.oldest_in(ContainerLog("x", "local", "/nowhere")) == (None, "driver local: not read")


def test_bounds_from_config_files(tmp_path):
    paths = BoxPaths(tmp_path / "root")
    paths.caddy.mkdir(parents=True)
    assert docker_logs.caddy_bound(paths).startswith("unreadable")
    (paths.caddy / "compose.yml").write_text(
        'services:\n  caddy:\n    logging:\n      options:\n        max-size: "50m"\n        max-file: "5"\n')
    assert docker_logs.caddy_bound(paths) == "size: 5 x 50 MB (caddy/compose.yml)"
    daemon = tmp_path / "daemon.json"
    assert "does not exist" in docker_logs.daemon_bound(daemon)
    daemon.write_text("{not json")
    assert docker_logs.daemon_bound(daemon).startswith("unreadable")
    daemon.write_text(json.dumps({"log-opts": {"max-size": "10m", "max-file": "3"}}))
    assert docker_logs.daemon_bound(daemon).startswith("size: 3 x 10 MB")


def test_collect_rows_flag_exceeding_caddy_and_report_problems(tmp_path):
    paths = BoxPaths(tmp_path / "root")
    paths.caddy.mkdir(parents=True)
    caddy = _container(tmp_path, "boxmunge-caddy", {"": _line("2026-10-01")})
    ok = _container(tmp_path, "web", {"": _line("2026-12-01")})
    bad = _container(tmp_path, "db", {"": b"garbage\n"})
    loc = ContainerLog("job", "local", "")
    rows = docker_logs.collect(paths, timedelta(days=30), [caddy, ok, bad, loc],
                               tmp_path / "daemon.json")
    assert rows[0].exceeds_by(NOW).days == 36
    assert rows[1].source == "containers (3)" and rows[1].oldest.month == 12
    assert any("db:" in n for n in rows[1].notes) and any("job: driver local" in n for n in rows[1].notes)
    assert rows[1].exceeds_by(NOW) is None
