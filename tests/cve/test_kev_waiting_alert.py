# SPDX-License-Identifier: Apache-2.0
"""A CISA catalog the box waits to take is told once per cause, at normal
priority; a stale one alerts every night (commands.security_kev)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.commands import security_kev
from boxmunge.cve import kev_http, kev_refresh
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_refresh import refresh_from
from boxmunge.paths import BoxPaths
from tests.cve.test_kev_corrections import _Resp

SOURCE = "https://kev.example/feed.json"
DAY = timedelta(days=1)
IDS = [f"CVE-2021-{i:05d}" for i in range(1400)]


@pytest.fixture
def nights(tmp_path, monkeypatch):
    """Run nights in turn: each serves a catalog; the alerts it sent."""
    paths = BoxPaths(root=tmp_path)
    start = datetime.now(timezone.utc)
    clock, sent, delivered = [start], [], [True]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0]
    monkeypatch.setattr(kev_refresh, "datetime", Clock)
    monkeypatch.setattr(security_kev, "refresh_kev",
                        lambda p, *, nightly: refresh_from(p, (SOURCE,), nightly=nightly))
    monkeypatch.setattr(security_kev, "load_kev", load_kev)
    monkeypatch.setattr(security_kev, "send_alerts", lambda alerts, p: (
        sent.extend(alerts), len(alerts) if delivered[0] else 0)[1])

    def night(n, ids, released, *, nightly=True, deliver=True):
        clock[0], delivered[0] = start + n * DAY, deliver
        body = ids if isinstance(ids, Exception) else json.dumps({
            "dateReleased": (start + released).isoformat(),
            "vulnerabilities": [{"cveID": c} for c in ids]}).encode()

        def open_(req):
            if isinstance(body, Exception):
                raise body
            return _Resp(body)
        monkeypatch.setattr(kev_http, "_open", open_)
        sent.clear()
        security_kev.refresh_kev_and_alert(paths, clock[0], nightly=nightly)
        return list(sent)
    return night


HOUR = timedelta(hours=1)


def test_a_waiting_correction_is_told_once_and_then_taken(nights):
    assert nights(0, IDS, -DAY) == []
    [alert] = nights(1, IDS[200:], -DAY + HOUR)
    assert (alert.kind, alert.priority) == ("kev_waiting", 0)
    assert "Nothing to do" in alert.body and "egress" not in alert.body
    assert "200 cached CVEs are missing" in alert.body and SOURCE in alert.body
    for n in range(2, 5):
        assert nights(n, IDS[200:], -DAY + n * HOUR) == []
    [alert] = nights(5, IDS[200:], -DAY + 5 * HOUR)
    assert alert.kind == "kev_withdrawn"
    # Another refusal is told again.
    assert [a.kind for a in nights(7, IDS[400:], 2 * HOUR)] == ["kev_waiting"]


def test_another_cause_is_told(nights):
    nights(0, IDS, -DAY)
    assert len(nights(1, IDS[200:], -DAY)) == 1  # the same release: not newer
    assert nights(2, IDS[200:], -DAY) == []
    [alert] = nights(3, IDS[200:], -DAY + HOUR)  # newer now: waits for the days
    assert alert.kind == "kev_waiting" and "separate days" in alert.body


def test_an_undelivered_notice_is_sent_again_and_the_watch_sends_none(nights):
    nights(0, IDS, -DAY)
    assert nights(1, IDS[200:], -DAY + HOUR, nightly=False) == []
    assert len(nights(1, IDS[200:], -DAY + HOUR, deliver=False)) == 1
    assert len(nights(1, IDS[200:], -DAY + HOUR)) == 1
    assert nights(1, IDS[200:], -DAY + HOUR) == []


def test_a_frozen_catalog_alerts_once_stale_without_blaming_egress(nights):
    nights(0, IDS, -DAY)
    for n in range(1, 9):
        nights(n, IDS[5:], -DAY)
    for n in (9, 10):
        [alert] = nights(n, IDS[5:], -DAY)
        assert (alert.kind, alert.priority) == ("kev_stale", 1)
        assert "Check egress" not in alert.body and "Nothing to do" not in alert.body
        assert "check what they serve" in alert.body


def test_an_unusable_catalog_still_alerts_every_night(nights):
    nights(0, IDS, -DAY)
    for n in (1, 2):
        [alert] = nights(n, IDS[:50], -DAY + HOUR)
        assert (alert.kind, alert.priority) == ("kev_stale", 1) and "Check egress" in alert.body


def test_a_source_that_alternates_is_told_once(nights):
    """A full list between two short ones is not a new reason."""
    nights(0, IDS, -DAY)
    assert [a.kind for a in nights(1, IDS[200:], -DAY + HOUR)] == ["kev_waiting"]
    for n in range(2, 20, 2):
        assert nights(n, IDS, -DAY + n * HOUR) == []
        assert nights(n + 1, IDS[200:], -DAY + (n + 1) * HOUR) == []
    # Long gone and back again, it is news.
    nights(30, IDS, 29 * DAY)
    assert [a.kind for a in nights(31, IDS[200:], 30 * DAY)] == ["kev_waiting"]


def test_a_wait_is_told_although_a_later_source_answered(nights, monkeypatch):
    mirror = "https://mirror.example/kev.json"
    nights(0, IDS, -DAY)
    monkeypatch.setattr(security_kev, "refresh_kev",
                        lambda p, *, nightly: refresh_from(p, (SOURCE, mirror), nightly=nightly))
    short, full = (json.dumps({"dateReleased": (datetime.now(timezone.utc) - age).isoformat(),
                               "vulnerabilities": [{"cveID": c} for c in ids]}).encode()
                   for ids, age in ((IDS[200:], HOUR), ([*IDS, "CVE-2026-1"], 2 * HOUR)))
    # ``night`` sets one answer for every source: give the mirror its own.
    monkeypatch.setattr(kev_refresh, "download", lambda url, **k: kev_http.Downloaded(
        full if url == mirror else short, None, None))
    [alert] = nights(1, IDS, -DAY)
    assert alert.kind == "kev_waiting" and SOURCE in alert.body
    assert f"from {mirror}" in alert.body
    assert "at risk" not in alert.body and "not counted until the box takes it" in alert.body
    assert nights(2, IDS, -DAY) == []
