# SPDX-License-Identifier: Apache-2.0
"""A list judged while something else happens to it: another source answers,
another refresh replaces the cache during the download, or the lock stays
held (cve.kev_refresh, cve.kev_enisa, cve.kev_corrections)."""
from __future__ import annotations

import fcntl
import json
import urllib.error
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from boxmunge.cve import kev_http, kev_lock
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_config import KevConfig
from boxmunge.cve.kev_corrections import last_failure
from boxmunge.cve.kev_enisa import ENISA_URL, refresh_enisa
from boxmunge.cve.kev_refresh import refresh_from
from boxmunge.cve.kev_vulncheck import VULNCHECK_URL, refresh_vulncheck
from boxmunge.cve.kev_withdrawals import load_withdrawals
from boxmunge.lock_file import LockFile
from tests.cve.test_kev_corrections import (  # noqa: F401 — box, answer and clock are fixtures
    _PAD, CISA, DAY, NOW, _added_on, _before, _body, _cached, _corrected, _health, _Resp,
    answer, box, clock,
)

MIRROR = "https://mirror.example/kev.json"
HOUR = timedelta(hours=1)


def _serve(monkeypatch, answers) -> None:
    """{url: (ids, released) | an exception | a callable giving either}."""
    def open_(req):
        got = answers[req.full_url]
        got = got() if callable(got) else got
        if isinstance(got, Exception):
            raise got
        ids, released = got
        return _Resp(json.dumps({"dateReleased": released.isoformat(),
                                 "vulnerabilities": [{"cveID": c} for c in ids]}).encode())
    monkeypatch.setattr(kev_http, "_open", open_)


# ---------- two sources ----------

def test_a_mirrors_newer_answer_starts_the_count_over(box, monkeypatch, clock):  # noqa: F811
    """A copy newer than the cache that lists the CVEs speaks for them all."""
    start = clock[0]
    released = start - DAY
    _serve(monkeypatch, {CISA: (_PAD, released)})
    assert refresh_from(box, (CISA,)).updated

    def day(n, mirror):
        clock[0] = start + n * DAY
        _serve(monkeypatch, {CISA: (_PAD[200:], start + n * HOUR), MIRROR: mirror})
        return refresh_from(box, (CISA, MIRROR)).failures[0].waiting.settles
    assert "(this is day 1," in day(1, OSError("down"))
    assert "(this is day 2," in day(2, (_PAD, released + HOUR))
    assert "(this is day 1," in day(3, OSError("down"))


def _two(box, sources=(CISA, MIRROR)):  # noqa: F811
    box.config_file.write_text(yaml.safe_dump({"hostname": "box.example.com", "kev": {
        "sources": list(sources), "enisa": {"enabled": False}}}))


def test_health_shows_a_wait_although_a_later_source_answered(box, monkeypatch, clock):  # noqa: F811
    _two(box)
    start = clock[0]
    _serve(monkeypatch, {CISA: (_PAD, start - DAY)})
    assert refresh_from(box, (CISA,)).updated
    assert "cisa_kev" not in _health(box, clock[0]).detail
    clock[0] = start + HOUR
    _serve(monkeypatch, {CISA: (_PAD[200:], start), MIRROR: (_PAD, start - HOUR)})
    result = refresh_from(box, (CISA, MIRROR))
    assert result.source == MIRROR and [f.source for f in result.waiting] == [CISA]
    clock[0] += HOUR / 2
    check = _health(box, clock[0])
    assert check.status == "ok" and "cisa_kev still usable" in check.detail
    assert "200 cached CVEs are missing" in check.detail
    # An old wait is not today's news.
    assert "cisa_kev" not in _health(box, clock[0] + 2 * DAY).detail


def test_health_drops_a_later_sources_wait_once_the_first_answers(box, monkeypatch, clock):  # noqa: F811
    _two(box)
    start = clock[0]
    _serve(monkeypatch, {CISA: (_PAD, start - DAY)})
    refresh_from(box, (CISA,))
    clock[0] = start + HOUR
    _serve(monkeypatch, {CISA: OSError("down"), MIRROR: (_PAD[200:], start)})
    assert refresh_from(box, (CISA, MIRROR)).waiting
    assert "cisa_kev still usable" in _health(box, clock[0]).detail
    clock[0] = start + 2 * HOUR
    _serve(monkeypatch, {CISA: (_PAD, start)})
    assert refresh_from(box, (CISA, MIRROR)).updated
    assert "cisa_kev" not in _health(box, clock[0]).detail


# ---------- the cache is replaced during the download ----------

def test_cisa_is_judged_by_the_cache_as_it_is_after_the_download(box, monkeypatch):  # noqa: F811
    start = datetime.now(timezone.utc)
    _serve(monkeypatch, {CISA: (_PAD[:1500], start - DAY)})
    assert refresh_from(box, (CISA,)).updated

    def meanwhile():
        _serve(monkeypatch, {CISA: (_PAD, start - 2 * HOUR)})
        assert refresh_from(box, (CISA,)).updated
        return _PAD[:1500], start - HOUR
    _serve(monkeypatch, {CISA: meanwhile})
    assert refresh_from(box, (CISA,)).waiting  # it lacks what the other one added
    assert load_kev(box).cve_ids == set(_PAD)


def test_the_eu_list_is_judged_by_the_cache_as_it_is_after_the_download(box, monkeypatch):  # noqa: F811
    more = {**_corrected(), **_added_on("2026-12-29", 100)}
    replies = [_corrected(), more]

    def open_(req):
        reply = replies.pop(0)
        if replies:
            assert refresh_enisa(box, KevConfig(), NOW).status == "updated"
        return _Resp(_body(reply))
    monkeypatch.setattr(kev_http, "_open", open_)
    result = refresh_enisa(box, KevConfig(), NOW)
    assert result.failed and "100 cached CVEs are missing" in result.error
    assert set(_cached(box)["entries"]) == set(more)


def _with_etag(path) -> None:
    """Without one the box does not ask whether its copy is unchanged."""
    path.write_text(json.dumps({**json.loads(path.read_text()), "etag": "v1"}))


def _not_modified(url: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(url, 304, "Not Modified", None, None)


def test_a_304_does_not_confirm_a_cisa_catalog_replaced_meanwhile(box, monkeypatch):  # noqa: F811
    start = datetime.now(timezone.utc)
    _serve(monkeypatch, {CISA: (_PAD, start - DAY)})
    assert refresh_from(box, (CISA,)).updated
    _with_etag(box.kev_catalog)
    after = []

    def meanwhile():
        _serve(monkeypatch, {CISA: ([*_PAD, "CVE-2026-1"], start - HOUR)})
        assert refresh_from(box, (CISA,)).updated
        after.append(box.kev_catalog.read_text())
        return _not_modified(CISA)
    _serve(monkeypatch, {CISA: meanwhile})
    assert refresh_from(box, (CISA,)).updated
    assert box.kev_catalog.read_text() == after[0]


def test_a_304_does_not_confirm_an_eu_list_replaced_meanwhile(box, monkeypatch):  # noqa: F811
    _with_etag(box.kev_enisa)
    after = []

    def open_(req):
        if after:
            return _Resp(_body(_corrected()))
        after.append("")
        assert refresh_enisa(box, KevConfig(), NOW).status == "updated"
        after.append(box.kev_enisa.read_text())
        raise _not_modified(ENISA_URL)
    monkeypatch.setattr(kev_http, "_open", open_)
    # Asked about the copy before.
    assert refresh_enisa(box, KevConfig(), NOW + HOUR).status == "unchanged"
    assert box.kev_enisa.read_text() == after[1]


# ---------- the lock stays held ----------

@contextmanager
def _held(paths, monkeypatch):
    monkeypatch.setattr(kev_lock, "WAIT_SECONDS", 0.1)
    with LockFile(paths.kev_lists_lock) as lock:
        assert lock.acquire(fcntl.LOCK_EX)
        yield


def test_health_says_the_eu_list_waits_for_the_lock(box, answer, monkeypatch):  # noqa: F811
    answer(_corrected())
    with _held(box, monkeypatch):
        assert answer(_corrected(), NOW + HOUR).failed
    check = _health(box, NOW + HOUR)
    assert "eu_kev still usable" in check.detail and "has held" in check.detail
    assert "The next refresh tries again" in check.detail
    assert not answer(_corrected(), NOW + 2 * HOUR).failed
    assert "has held" not in _health(box, NOW + 2 * HOUR).detail


def test_health_says_cisas_list_waits_for_the_lock(box, monkeypatch, clock):  # noqa: F811
    _two(box, (CISA,))
    _serve(monkeypatch, {CISA: (_PAD, clock[0] - DAY)})
    assert refresh_from(box, (CISA,)).updated
    clock[0] += HOUR
    with _held(box, monkeypatch):
        assert refresh_from(box, (CISA,)).failures[0].kind == "rejected"
    check = _health(box, clock[0])
    assert "cisa_kev still usable" in check.detail and "has held" in check.detail
    clock[0] += HOUR
    assert refresh_from(box, (CISA,)).updated
    assert "has held" not in _health(box, clock[0]).detail


def test_vulnchecks_failure_is_noted_although_the_lock_is_held(box, monkeypatch):  # noqa: F811
    monkeypatch.setattr(kev_http, "_open", lambda req: _Resp(b"[]"))
    with _held(box, monkeypatch):
        assert refresh_vulncheck(box, KevConfig(vulncheck_token="t"), NOW).failed
    assert last_failure(box, VULNCHECK_URL).refused


# ---------- a cached date to come ----------

@pytest.mark.parametrize(("newest", "held"), [("2026-12-31", True), ("2027-01-01", False)])
def test_a_baseline_is_ignored_only_when_more_than_a_day_ahead(box, answer, newest, held):  # noqa: F811
    """``newest_added`` may be a day ahead: a source's day starts earlier."""
    answer(_before())
    box.kev_enisa.write_text(json.dumps({**_cached(box), "newest_added": newest}))
    assert answer(_corrected()).failed is held  # its newest entry is from 2026-12-29
    assert bool(load_withdrawals(box)) is not held
