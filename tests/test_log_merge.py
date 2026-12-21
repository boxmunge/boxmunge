# SPDX-License-Identifier: Apache-2.0
"""One time-ordered stream out of compose's per-container log chunks."""
from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from boxmunge.log_merge import (
    compose_logs_merged, format_api, format_cli, merge_tail, parse_compose_logs,
)

RAW = (
    "stats-1  | 2026-12-09T10:00:00.5Z s9\n"
    "stats-1  | 2026-12-10T10:00:00Z s10\n"
    "stats-1  | 2026-12-11T10:00:00.000000001Z s11\n"
    "web-1    | 2026-12-09T10:00:00.25Z w9a\n"
    "web-1    | 2026-12-09T23:00:00.123456789Z w9b\n"
)


def _msgs(entries) -> list[str]:
    return [e.message for e in entries]


def test_chunks_interleave_by_docker_time() -> None:
    # fractional seconds of differing length compare numerically, not as text
    assert _msgs(merge_tail(RAW, 10)) == ["w9a", "s9", "w9b", "s10", "s11"]


def test_equal_timestamps_keep_input_order() -> None:
    raw = ("a-1  | 2026-01-01T00:00:00Z a1\na-1  | 2026-01-01T00:00:00Z a2\n"
           "b-1  | 2026-01-01T00:00:00Z b1\n")
    assert _msgs(merge_tail(raw, 10)) == ["a1", "a2", "b1"]


def test_tail_keeps_newest_across_services() -> None:
    assert _msgs(merge_tail(RAW, 2)) == ["s10", "s11"]


def test_continuation_lines_follow_their_service_entry() -> None:
    raw = ("web-1    | 2026-01-01T00:00:01Z boom\n"
           "web-1    |   at frame 1\n"
           "stats-1  | 2026-01-01T00:00:02Z tick\n"
           "web-1    |   at frame 2\n")
    entries = merge_tail(raw, 10)
    assert _msgs(entries) == ["boom", "tick"]
    assert entries[0].continuation == ["  at frame 1", "  at frame 2"]
    assert format_api(entries).splitlines() == [
        "2026-01-01 00:00:01.000 web-1  | boom", "      at frame 1", "      at frame 2",
        "2026-01-01 00:00:02.000 stats-1  | tick"]


def test_unprefixed_line_attaches_to_previous_entry() -> None:
    entries = merge_tail("web-1  | 2026-01-01T00:00:01Z a\nloose note\n", 5)
    assert len(entries) == 1 and entries[0].continuation == ["loose note"]


def test_leading_untimestamped_line_is_kept_verbatim_and_sorts_first() -> None:
    entries = merge_tail("web-1  | orphan\nweb-1  | 2026-01-01T00:00:01Z a\n", 5)
    assert format_api(entries).splitlines() == ["web-1  | orphan", "2026-01-01 00:00:01.000 web-1  | a"]


def test_service_with_no_logs_and_empty_input() -> None:
    raw = "web-1  | 2026-01-01T00:00:01Z only\n"
    assert _msgs(merge_tail(raw, 10)) == ["only"]
    assert merge_tail("", 10) == [] and format_api([]) == ""


def test_message_may_contain_pipe_and_timestamp_text() -> None:
    e, = parse_compose_logs("web-1  | 2026-01-01T00:00:01Z a | b 2026-01-01T00:00:00Z c\n")
    assert (e.service, e.message) == ("web-1", "a | b 2026-01-01T00:00:00Z c")


def test_formats() -> None:
    entries = merge_tail(RAW, 1)
    assert format_api(entries) == "2026-12-11 10:00:00.000 stats-1  | s11\n"
    assert format_cli(entries) == "stats-1  | 12-11 10:00:00.000  s11\n"


def test_capture_asks_for_timestamps_and_tail_per_container() -> None:
    with patch("boxmunge.docker.compose_logs_capture", return_value=RAW) as cap:
        got = compose_logs_merged(Path("/p"), tail=3, project_name="shop",
                                  compose_files=["compose.yml"])
    assert _msgs(got) == ["w9b", "s10", "s11"]
    assert cap.call_args.kwargs["timestamps"] is True and cap.call_args.kwargs["tail"] == 3


def test_docker_command_adds_timestamps_flag() -> None:
    from boxmunge import docker
    with patch("boxmunge.docker._run") as run:
        run.return_value.stdout = ""
        docker.compose_logs_capture(Path("/p"), project_name="shop", timestamps=True)
        docker.compose_logs_capture(Path("/p"), project_name="shop")
    with_ts, without = (c.args[0] for c in run.call_args_list)
    assert "--timestamps" in with_ts and "--no-color" in with_ts
    assert "--timestamps" not in without


FORGERY = ("web-1  | 2026-01-01T00:00:01Z a\rstats-1  | 2999-01-01T00:00:00Z forged\n"
           "web-1  | 2026-01-01T00:00:02Z b\x0bstats-1  | 2999-01-01T00:00:00Z forged\n"
           "web-1  | 2026-01-01T00:00:03Z c\u2028stats-1  | 2999-01-01T00:00:00Z forged\x1b[2J\x85x\n")


def test_line_break_characters_in_messages_never_forge_entries() -> None:
    entries = merge_tail(FORGERY, 10)
    assert [e.service for e in entries] == ["web-1"] * 3
    for render in (format_api, format_cli):
        out = render(entries)
        assert len(out.splitlines()) == 3 and out.count("\n") == 3
        assert all(l.startswith(("2026", "web-1")) for l in out.splitlines())
        assert "\x1b" not in out
