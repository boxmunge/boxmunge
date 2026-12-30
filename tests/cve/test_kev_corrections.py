# SPDX-License-Identifier: Apache-2.0
"""A corrected known-exploited list is accepted without the operator; a
partial or older one is not, and health says why (cve.kev_corrections).
Offline: the HTTP open is stubbed."""
from __future__ import annotations

import json
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge.cve import kev_http
from boxmunge.cve.exploited import ExploitedSource, load_exploited
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_config import KevConfig
from boxmunge.cve.kev_corrections import KEV_STEADY_DAYS, last_failure, refusal
from boxmunge.cve.kev_enisa import ENISA_URL, refresh_enisa
from boxmunge.cve.kev_refresh import refresh_from
from boxmunge.cve.kev_vulncheck import VULNCHECK_URL, refresh_vulncheck
from boxmunge.cve.kev_watch_state import WatchState, write_watch
from boxmunge.cve.kev_withdrawals import KevWithdrawalsError, load_withdrawals
from boxmunge.health_checks import security as health_security
from boxmunge.health_checks.security import check_kev_watch_freshness
from boxmunge.paths import BoxPaths

REAL = json.loads((Path(__file__).parents[1] / "fixtures/enisa_correction.json").read_text())
NOW = datetime(2026, 12, 30, 3, 0, tzinfo=timezone.utc)
FETCHED = datetime(2026, 12, 18, 12, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)
_PAD = [f"CVE-2021-{i:05d}" for i in range(REAL["kept"] - len(REAL["retagged"]))]
Entries = dict[str, tuple[str, list[str]]]


def _before() -> Entries:
    """ENISA's list as the boxes cached it, before the correction."""
    both = ["cisa_kev", "eukev_kev"]
    return {**{c: ("2025-10-06", ["cisa_kev"]) for c in _PAD},
            **{c: ("2025-10-06", both) for c in REAL["retagged"]},
            **{c: ("2025-10-06", ["eukev_kev"]) for c in REAL["removed"]}}


def _corrected() -> Entries:
    kept = {c: (day, ["cisa_kev"]) for c, (day, _) in _before().items()
            if c not in REAL["removed"]}
    return {**kept, **{c: (day, tags) for c, (day, tags) in REAL["added"].items()}}


def _body(entries: Entries) -> bytes:
    return json.dumps([{"cveId": c, "dateAdded": day, "sources": tags}
                       for c, (day, tags) in entries.items()]).encode()


class _Resp:
    headers: dict = {}

    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read1(self, limit: int = -1) -> bytes:
        body, self._body = self._body, b""
        return body


@pytest.fixture
def box(tmp_path, monkeypatch) -> BoxPaths:
    """A box as 0.14.0 left it: its cache has no ``newest_added``."""
    paths = BoxPaths(root=tmp_path)
    paths.config_file.parent.mkdir(parents=True)
    paths.config_file.write_text("hostname: box.example.com\n")
    paths.kev_enisa.parent.mkdir(parents=True)
    paths.kev_enisa.write_text(json.dumps({
        "fetched_at": FETCHED.isoformat(), "etag": None, "last_modified": None,
        "entries": {c: tags for c, (_, tags) in _before().items()}}))
    monkeypatch.setattr(health_security, "KEV_WATCH_TIMER", tmp_path / "absent")
    return paths


@pytest.fixture
def answer(box, monkeypatch):
    """Refresh ENISA's list with a given answer at a given time."""
    def ask(what, now=NOW):
        def open_(req):
            if isinstance(what, Exception):
                raise what
            return _Resp(what if isinstance(what, bytes) else _body(what))
        monkeypatch.setattr(kev_http, "_open", open_)
        return refresh_enisa(box, KevConfig(), now)
    return ask


def _cached(paths: BoxPaths) -> dict:
    return json.loads(paths.kev_enisa.read_text())


def _health(paths: BoxPaths, now=NOW):
    write_watch(paths, WatchState(now, frozenset()))
    return check_kev_watch_freshness(paths, now=now)


def _without(entries: Entries, *gone: str) -> Entries:
    return {c: e for c, e in entries.items() if c not in gone}


def _added_on(day: str, n: int, start: int = 90000) -> Entries:
    return {f"CVE-2026-{i}": (day, ["cisa_kev"]) for i in range(start, start + n)}


def test_the_real_correction_is_taken_at_the_next_refresh(box, answer):
    assert answer(_corrected()).status == "updated"
    doc = _cached(box)
    assert len(doc["entries"]) == 1911 and doc["newest_added"] == "2026-12-29"
    # Recorded, so a quarantine held for one waits for the operator.
    assert set(load_withdrawals(box)) == set(REAL["removed"])
    assert ExploitedSource.EU not in load_exploited(box, NOW.date()).stale
    assert _health(box).status == "ok" and not box.kev_refresh.exists()


def test_a_cut_short_or_empty_list_is_refused(box, answer):
    before = box.kev_enisa.read_text()
    full = _body(_corrected())
    for body in (full[:len(full) // 2], b"[]",
                 _body(dict(list(_corrected().items())[:1500]))):
        assert answer(body).failed
    assert box.kev_enisa.read_text() == before and load_withdrawals(box) == {}


def test_an_older_copy_is_refused_however_long_it_is_served(box, answer):
    answer(_corrected())
    before = box.kev_enisa.read_text()
    for n in range(12):
        result = answer(_before(), NOW + n * DAY)
        assert result.failed and "25 cached CVEs are missing" in result.error
        assert "may be an older copy" in result.error
    assert box.kev_enisa.read_text() == before


def test_an_older_copy_lacking_only_a_few_entries_is_refused(box, answer):
    answer(_corrected())
    last = [c for c, (day, _) in REAL["added"].items() if day == "2026-12-29"]
    older = _without(_corrected(), *last)
    assert len(last) == 4
    answer(_without(_corrected(), *last[:2]))  # same newest day: a correction of two
    assert set(last[:2]) <= set(load_withdrawals(box))
    result = answer(older)
    assert result.failed and "it is an older copy" in result.error
    assert not answer({**older, **_added_on("2026-12-29", 1)}).failed


def test_a_large_correction_is_taken_after_steady_days(box, answer):
    """More than 1 %, so it waits; the list stays usable all the while."""
    gone = _PAD[:200]
    answer(_corrected(), NOW)
    new = {**_without(_corrected(), *gone), **_added_on("2026-12-30", 1)}
    for n in range(KEV_STEADY_DAYS - 1):
        now = NOW + n * DAY
        for hour in (0, 6, 12):  # many downloads on a day count once
            result = answer(new, now + timedelta(hours=hour))
            assert result.failed
        assert f"this is day {n + 1}, so on 2027-01-03" in result.error
        assert _health(box, now + timedelta(hours=12)).status == "ok"
    assert answer(new, NOW + (KEV_STEADY_DAYS - 1) * DAY).status == "updated"
    assert set(gone) <= set(load_withdrawals(box))
    assert not json.loads(box.kev_refresh.read_text())["sources"]


def test_a_second_correction_does_not_start_the_wait_over(box, answer):
    new = {**_without(_corrected(), *_PAD[:200]), **_added_on("2026-12-30", 1)}
    for n in range(KEV_STEADY_DAYS - 1):
        assert answer(new, NOW + n * DAY).failed
    assert not answer(_without(new, *_PAD[200:203]), NOW + (KEV_STEADY_DAYS - 1) * DAY).failed


def test_answers_cut_at_different_places_never_settle(box, answer):
    for n in range(3 * KEV_STEADY_DAYS):
        gone = _PAD[(n % 3) * 300:(n % 3) * 300 + 300]
        assert answer(_without(_corrected(), *gone), NOW + n * DAY).failed


def test_days_long_ago_do_not_count(box, answer):
    new = _without(_corrected(), *_PAD[:200])
    for n in range(KEV_STEADY_DAYS - 1):
        answer(new, NOW + n * DAY)
    result = answer(new, NOW + 40 * DAY)
    assert result.failed and "this is day 1" in result.error


def test_many_refreshes_cannot_empty_the_list_a_little_at_a_time(box, monkeypatch):
    cached = frozenset(_PAD)
    now = datetime.now(timezone.utc)
    box.kev_withdrawn.write_text(json.dumps({"withdrawn": {
        f"CVE-1999-{i}": {"source": ENISA_URL, "at": now.isoformat()} for i in range(15)}}))
    listed = cached - set(_PAD[:4]) | {f"CVE-2026-{i}" for i in range(9)}
    assert len(cached) // 100 == 18
    assert refusal(box, ENISA_URL, cached, listed, newer=True, now=now) is not None
    assert refusal(box, ENISA_URL, cached, listed, newer=True, now=now + DAY) is None
    few = cached - set(_PAD[1:4])
    assert refusal(box, ENISA_URL, cached, few, newer=True, now=now) is None  # 18 of 18
    box.kev_withdrawn.write_text(json.dumps({"withdrawn": {
        f"CVE-1999-{i}": {"source": ENISA_URL, "at": now.isoformat()} for i in range(16)}}))
    assert "within a day" in refusal(box, ENISA_URL, cached, few, newer=True, now=now)
    assert refusal(box, VULNCHECK_URL, cached, listed, newer=True, now=now) is None


def test_an_unreadable_withdrawals_file_accepts_nothing(box, answer):
    box.kev_withdrawn.write_text("{")
    before = box.kev_enisa.read_text()
    assert answer(_corrected()).failed
    assert box.kev_enisa.read_text() == before
    with pytest.raises(KevWithdrawalsError):
        refusal(box, ENISA_URL, frozenset(_PAD), frozenset(), newer=True, now=NOW)


def test_an_entry_no_source_lists_any_more_is_a_removal(box, answer):
    """Kept with an empty ``sources``, it would leave the list unrecorded."""
    cve = REAL["removed"][0]
    assert not answer({**_corrected(), cve: ("2025-10-06", [])}).failed
    assert cve not in _cached(box)["entries"] and cve in load_withdrawals(box)


def test_a_date_to_come_does_not_make_a_list_newer(box, answer):
    older = _without({**_before(), **_added_on("2030-01-01", 9)}, *_PAD[:5])
    assert "older copy" in answer(older).error


def test_an_unreadable_refresh_record_is_started_afresh(box, answer):
    box.kev_refresh.write_text("{")
    assert "cannot read the KEV refresh record" in _health(box).detail
    assert answer(b"[]").failed
    assert last_failure(box, ENISA_URL).refused


# ---------- health ----------

def test_health_says_why_a_list_is_stuck_and_when_it_settles(box, answer):
    answer(_without(_corrected(), *_PAD[:200]))
    check = _health(box)
    assert check.status == "warn"
    assert "eu_kev not usable: last fetched 12 days ago (limit 8)" in check.detail
    assert "was refused: 205 cached CVEs are missing" in check.detail
    assert "Nothing to do" in check.detail and "on 2027-01-03" in check.detail
    assert "sudo" not in check.detail and "root" not in check.detail


def test_health_mentions_a_refusal_before_the_list_goes_stale(box, answer):
    answer(_corrected())
    answer(_before(), NOW + DAY)
    check = _health(box, NOW + DAY)
    assert check.status == "ok"
    assert "eu_kev still usable" in check.detail and "25 cached CVEs" in check.detail


def test_health_says_a_source_is_unreachable(box, answer):
    answer(urllib.error.HTTPError(ENISA_URL, 503, "Un\x1bavailable", None, None))
    detail = _health(box).detail
    assert "got no list: HTTP 503 Un?available" in detail
    assert "check that it can reach https://euvdservices.enisa.europa.eu" in detail


def test_health_names_a_refused_vulncheck_token(box, monkeypatch):
    def refuse(req):
        raise urllib.error.HTTPError(VULNCHECK_URL, 401, "Unauthorized", None, None)
    monkeypatch.setattr(kev_http, "_open", refuse)
    refresh_vulncheck(box, KevConfig(vulncheck_token="tok"), NOW)
    failure = last_failure(box, VULNCHECK_URL)
    assert not failure.refused and "kev.vulncheck.token" in failure.advice


# ---------- CISA's catalog, the same rule ----------

CISA = "https://kev.example/feed.json"


def _cisa(monkeypatch, paths, ids, released):
    body = json.dumps({"dateReleased": released.isoformat(),
                       "vulnerabilities": [{"cveID": c} for c in ids]}).encode()
    monkeypatch.setattr(kev_http, "_open", lambda req: _Resp(body))
    return refresh_from(paths, (CISA,))


def test_cisa_corrections_follow_the_same_rule(box, monkeypatch):
    released = datetime.now(timezone.utc) - DAY
    assert _cisa(monkeypatch, box, _PAD, released).updated
    corrected = _PAD[5:] + [f"CVE-2026-{i}" for i in range(6)]
    # The same release with fewer entries is no correction.
    assert _cisa(monkeypatch, box, corrected, released).needs_alert
    result = _cisa(monkeypatch, box, corrected, released + timedelta(hours=1))
    assert result.updated and result.withdrawn == tuple(_PAD[:5])
    assert set(load_withdrawals(box)) == set(_PAD[:5])
    # Cut short, though newer.
    result = _cisa(monkeypatch, box, corrected[:1200], released + timedelta(hours=2))
    assert result.needs_alert and "Nothing to do" in result.failures[0].error
    assert load_kev(box).cve_ids == set(corrected)
