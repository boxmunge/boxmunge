# SPDX-License-Identifier: Apache-2.0
"""retention.head: the first live line of a segment, read without trust."""
import gzip
import json
import os
from datetime import datetime, timezone

import pytest

from boxmunge.retention.head import HeadError, first_live_line, line_time
from boxmunge.retention.rows import parse_time

LINE = b'{"log":"x\\n","stream":"stdout","time":"2026-11-09T12:00:00.123456789Z"}'


def test_first_line(tmp_path):
    f = tmp_path / "seg"
    f.write_bytes(LINE + b"\n" + LINE + b"\n")
    assert first_live_line(f) == LINE


def test_blanked_first_lines_are_skipped(tmp_path):
    f = tmp_path / "seg"
    f.write_bytes(b" " * len(LINE) + b"\n" + b" " * 40 + b"\n" + LINE + b"\n")
    assert first_live_line(f) == LINE


def test_blanked_prefix_longer_than_a_chunk(tmp_path, monkeypatch):
    monkeypatch.setattr("boxmunge.retention.head.CHUNK", 64)
    f = tmp_path / "seg"
    f.write_bytes((b" " * 99 + b"\n") * 5 + LINE + b"\n")
    assert first_live_line(f) == LINE


def test_entirely_blank_or_empty_is_none(tmp_path):
    (tmp_path / "blank").write_bytes((b" " * 50 + b"\n") * 3)
    (tmp_path / "empty").write_bytes(b"")
    assert first_live_line(tmp_path / "blank") is None
    assert first_live_line(tmp_path / "empty") is None


def test_symlinked_segment_is_refused_not_followed(tmp_path):
    (tmp_path / "real").write_bytes(LINE + b"\n")
    os.symlink(tmp_path / "real", tmp_path / "seg")
    with pytest.raises(HeadError, match="refused"):
        first_live_line(tmp_path / "seg")


def test_unreadable_file_is_reported(tmp_path):
    with pytest.raises(HeadError, match="cannot read"):
        first_live_line(tmp_path / "missing")


def test_runaway_line_is_refused(tmp_path):
    f = tmp_path / "seg"
    f.write_bytes(b"x" * ((1 << 20) + 10))
    with pytest.raises(HeadError, match="longer than"):
        first_live_line(f)


def test_gzip_segment(tmp_path):
    f = tmp_path / "seg.gz"
    f.write_bytes(gzip.compress(LINE + b"\n" + LINE + b"\n"))
    assert first_live_line(f) == LINE


def test_line_time_parses_nanoseconds_and_refuses_garbage():
    assert line_time(LINE, "time", "seg") == datetime(2026, 11, 9, 12, 0, 0, 123456, tzinfo=timezone.utc)
    for bad in (b'{"ts":"0001-01-01T00:00:00+01:00"}', b'{"ts":"9999-12-31T23:59:59-01:00"}',
                b"[" * 30000 + b"]" * 30000, b"not json", b'{"time": 5}', b'{"other": "x"}', b'{"time": "2026-11-09T12:00:00"}'):
        with pytest.raises(HeadError):
            line_time(bad, "ts" if b"ts" in bad[:8] else "time", "seg")


def test_parse_time_sql_form():
    assert parse_time("2026-11-07 10:00:00.123456789+00:00") == \
        datetime(2026, 11, 7, 10, 0, 0, 123456, tzinfo=timezone.utc)
    assert json.dumps(1)
