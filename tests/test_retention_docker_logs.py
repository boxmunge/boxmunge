# SPDX-License-Identifier: Apache-2.0
"""retention.docker_logs: bound and oldest line of Caddy's and containers' json-file logs."""
import json
import os

import pytest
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
    at, note = docker_logs.oldest_in(ContainerLog("x", "local", "/nowhere"))
    assert at is None and note.startswith("driver local: not read") and "not bounded" in note


def test_a_max_file_1_container_is_named_as_unbounded(tmp_path):
    c = _container(tmp_path, "a", {"": _line("2026-12-06")})
    c = ContainerLog(c.name, c.driver, c.log_path, "a" * 64, None,
                     {"max-size": "10m", "max-file": "1"})
    (tmp_path / "daemon.json").write_text("{}")
    rows = docker_logs.collect(BoxPaths(root=tmp_path), None, [c], tmp_path / "daemon.json")
    assert any("max-file 1: its age is not bounded" in n for n in rows[1].notes)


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


def test_unstarted_container_has_no_log_and_its_directory_is_not_read(tmp_path, monkeypatch):
    (tmp_path / "x-json.log.1").write_bytes(_line("2020-01-01"))
    monkeypatch.chdir(tmp_path)   # '.' must not be listed
    assert docker_logs.oldest_in(ContainerLog("x", "json-file", "")) == (None, "not started: no log")


def test_containers_row_says_when_oldest_covers_only_the_readable(tmp_path):
    paths = BoxPaths(tmp_path / "root")
    paths.caddy.mkdir(parents=True)
    ok = _container(tmp_path, "web", {"": _line("2026-12-01")})
    bad = _container(tmp_path, "db", {"": b"garbage\n"})
    row = docker_logs.collect(paths, None, [ok, bad], tmp_path / "d.json")[1]
    assert row.partial == "among the 1 readable (1 not read)"


def test_docker_unavailable_degrades_to_notes(tmp_path):
    paths = BoxPaths(tmp_path / "root")
    paths.caddy.mkdir(parents=True)
    rows = docker_logs.collect(paths, None, None, error="daemon down")
    assert len(rows) == 2 and all("cannot ask docker: daemon down" in r.oldest_note for r in rows)


def test_a_container_vanishing_before_inspect_keeps_the_others(monkeypatch):
    import subprocess
    from boxmunge.docker_run import DockerError
    doc = [{"Name": "/web", "LogPath": "/x/web-json.log", "HostConfig": {"LogConfig": {"Type": "json-file"}}}]

    def fake(cmd, capture=False, check=True, **kw):
        if cmd[1] == "ps":
            return subprocess.CompletedProcess(cmd, 0, "a\nb\n", "")
        return subprocess.CompletedProcess(cmd, 1, json.dumps(doc), "No such container: b")
    monkeypatch.setattr(docker_logs, "docker_run", fake)
    assert [c.name for c in docker_logs.list_containers()] == ["web"]

    def all_gone(cmd, capture=False, check=True, **kw):
        if cmd[1] == "ps":
            return subprocess.CompletedProcess(cmd, 0, "a\n", "")
        return subprocess.CompletedProcess(cmd, 1, "[]", "No such container: a")
    monkeypatch.setattr(docker_logs, "docker_run", all_gone)
    with pytest.raises(DockerError):
        docker_logs.list_containers()


def test_relative_logpath_is_refused():
    assert docker_logs.oldest_in(ContainerLog("x", "json-file", "rel/x-json.log")) == \
        (None, "refused: LogPath is not an absolute path")
