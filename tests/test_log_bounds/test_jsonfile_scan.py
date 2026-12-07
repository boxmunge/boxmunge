# SPDX-License-Identifier: Apache-2.0
"""jsonfile.scan: which lines of a json-file segment a run blanks, and where
it stops (the first young line, an incomplete or unexpected line)."""
from __future__ import annotations

import hashlib
import json

from boxmunge.log_bounds import jsonfile
from boxmunge.log_bounds.jsonfile import scan
from tests.test_log_bounds.conftest import ago
from tests.test_log_bounds.jsonlog import jline

CUT = ago(29)


def _runs_bytes(data: bytes, sc) -> bytes:
    return b"".join(data[o:o + n] for o, n, _ in sc.runs)


def test_expired_prefix_is_planned_and_the_first_young_line_stops_it() -> None:
    old = jline(ago(40)) + jline(ago(35))
    data = old + jline(ago(10)) + jline(ago(40))      # a later old line (clock step): kept
    sc = scan([data], CUT)
    assert _runs_bytes(data, sc) == old and sc.lines == 2
    assert sc.young is not None and abs(sc.young.time - ago(10)) < 1 and not sc.whole
    o, n, digest = sc.runs[0]
    assert digest == hashlib.sha256(data[o:o + n]).hexdigest()


def test_blank_lines_are_skipped_and_a_wholly_expired_segment_is_whole() -> None:
    data = b" " * 60 + b"\n" + jline(ago(40)) + jline(ago(31))
    sc = scan([data[:7], data[7:50], data[50:]], CUT)       # chunk boundaries anywhere
    assert sc.whole and sc.lines == 2 and sc.runs[0][0] == 61


def test_an_incomplete_last_line_is_never_touched() -> None:
    data = jline(ago(40)) + jline(ago(39))[:-9]
    sc = scan([data], CUT)
    assert sc.partial and sc.lines == 1 and not sc.whole
    assert sc.runs == [(0, len(jline(ago(40))), sc.runs[0][2])]


def test_an_unexpected_line_stops_the_scan_at_it() -> None:
    first = jline(ago(40))
    for bad in (b"garbage", b'{"log":"x","time":"2020-01-01T00:00:00Z","extra":1}',
                b'{"log":"x","stream":"stdin","time":"2020-01-01T00:00:00Z"}',
                b'{"log":"x","time":"0001-01-01T00:00:00Z"}',
                b'{"log":"x","time":"2020-01-01T00:00:00"}', b"[1,2]"):
        data = first + bad + b"\n" + jline(ago(40))
        sc = scan([data], CUT)
        assert sc.unexpected and str(len(first)) in sc.unexpected, bad
        assert sc.lines == 1 and not sc.whole


def test_a_torn_blank_is_finished_wherever_it_sits() -> None:
    line = jline(ago(40))
    front = b" " * 20 + line[20:]                                   # a process stopped
    back = line[:30] + b" " * (len(line) - 31) + b"\n"              # a power cut
    data = b" " * 9 + b"\n" + front + jline(ago(35)) + back + jline(ago(1))
    sc = scan([data], CUT)
    assert sc.torn and sc.lines == 1 and not sc.unexpected
    assert _runs_bytes(data, sc) == front + jline(ago(35)) + back


def test_a_torn_blank_is_left_while_a_hold_keeps_lines() -> None:
    torn = b" " * 20 + jline(ago(40))[20:]
    data = jline(ago(40), "kept") + torn + jline(ago(39), "drop") + jline(ago(1))
    sc = scan([data], CUT, keep=lambda e: "kept" in e.log)
    assert not sc.torn and sc.kept == 2 and sc.lines == 1    # the torn one counts as kept
    assert _runs_bytes(data, sc) == jline(ago(39), "drop")


def test_keep_holds_lines_back_without_stopping() -> None:
    data = jline(ago(40), "keep me") + jline(ago(39), "drop") + jline(ago(1))
    sc = scan([data], CUT, keep=lambda e: "keep" in e.log)
    assert sc.kept == 1 and sc.lines == 1 and not sc.whole
    assert _runs_bytes(data, sc) == jline(ago(39), "drop")


def test_runs_are_split_at_the_limit_on_line_boundaries(monkeypatch) -> None:
    monkeypatch.setattr(jsonfile, "RUN_LIMIT", 300)
    data = b"".join(jline(ago(40 - i / 100)) for i in range(20))
    sc = scan([data], CUT)
    assert len(sc.runs) > 3 and _runs_bytes(data, sc) == data
    assert all(data[o + n - 1:o + n] == b"\n" for o, n, _ in sc.runs)


def test_a_line_over_the_limit_is_unexpected(monkeypatch) -> None:
    monkeypatch.setattr(jsonfile, "LINE_LIMIT", 1000)
    data = jline(ago(40)) + jline(ago(40), "x" * 3000)
    sc = scan([data[i:i + 100] for i in range(0, len(data), 100)], CUT)
    assert sc.unexpected and "over" in sc.unexpected and sc.lines == 1


def test_hostile_log_text_cannot_forge_a_time_or_a_line() -> None:
    forged = '{"log":"x","time":"1999-01-01T00:00:00Z"}\n{"time":"2001-01-01T00:00:00Z"}'
    data = jline(ago(1), forged) + jline(ago(40))
    assert json.loads(data.split(b"\n")[0])["log"].startswith('{"log"')
    sc = scan([data], CUT)
    assert sc.lines == 0 and sc.young is not None


def test_blanked_keeps_length_and_newlines() -> None:
    data = jline(ago(40)) + jline(ago(39))
    out = jsonfile.blanked(data)
    assert len(out) == len(data) and out.count(b"\n") == 2 and not out.strip()


def test_a_torn_line_left_for_a_hold_keeps_the_segment_from_going_whole() -> None:
    torn = b" " * 20 + jline(ago(40))[20:]
    alone = scan([torn + jline(ago(39), "drop")], CUT, keep=lambda e: False)
    assert not alone.whole and alone.kept == 1 and alone.lines == 1


def test_every_power_cut_pattern_keeps_young_bytes_and_finishes_or_stops() -> None:
    """A run of three expired lines written as 64-byte pages reaching the
    disk in every subset, then scanned and blanked again until nothing is
    left to do: young bytes are never touched, and the expired region ends
    wholly blank, or the scan stops at a line blanked only in its middle
    (reported, never guessed at)."""
    old = b"".join(jline(ago(40 - i), "x" * 90) for i in range(3))
    young = jline(ago(1))
    pages = [(o, min(o + 64, len(old))) for o in range(0, len(old), 64)]
    stopped = 0
    for pattern in range(1 << len(pages)):
        data = bytearray(old + young)
        for i, (a, b) in enumerate(pages):
            if pattern >> i & 1:
                data[a:b] = jsonfile.blanked(old[a:b])
        for _ in range(3):
            sc = scan([bytes(data)], CUT)
            for o, n, _ in sc.runs:
                data[o:o + n] = jsonfile.blanked(bytes(data[o:o + n]))
            if not sc.runs:
                break
        assert bytes(data[len(old):]) == young, pattern
        if sc.unexpected:
            stopped += 1
        else:
            assert not bytes(data[:len(old)]).strip(), pattern
    assert stopped < 1 << len(pages)
