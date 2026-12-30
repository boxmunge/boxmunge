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
import yaml

from boxmunge.cve import kev_corrections, kev_enisa, kev_http, kev_refresh, kev_withdrawals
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
from boxmunge.state import StateError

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
    assert refusal(box, ENISA_URL, cached, few, newer=True, now=now).cause == "allowance"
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


def _cisa(monkeypatch, paths, ids, released, sources=(CISA,)):
    body = json.dumps({"dateReleased": released.isoformat(),
                       "vulnerabilities": [{"cveID": c} for c in ids]}).encode()
    monkeypatch.setattr(kev_http, "_open", lambda req: _Resp(body))
    return refresh_from(paths, sources)


def test_cisa_corrections_follow_the_same_rule(box, monkeypatch):
    released = datetime.now(timezone.utc) - DAY
    assert _cisa(monkeypatch, box, _PAD, released).updated
    corrected = _PAD[5:] + [f"CVE-2026-{i}" for i in range(6)]
    # The same release with fewer entries is no correction.
    result = _cisa(monkeypatch, box, corrected, released)
    assert result.waiting and not result.needs_alert
    result = _cisa(monkeypatch, box, corrected, released + timedelta(hours=1))
    assert result.updated and result.withdrawn == tuple(_PAD[:5])
    assert set(load_withdrawals(box)) == set(_PAD[:5])
    # Cut short, though newer.
    result = _cisa(monkeypatch, box, corrected[:1200], released + timedelta(hours=2))
    assert result.waiting and "missing" in result.failures[0].error
    assert load_kev(box).cve_ids == set(corrected)
    # Taken in full again: nothing is failing or counted any more.
    assert _cisa(monkeypatch, box, corrected, released + timedelta(hours=3)).updated
    assert last_failure(box, CISA) is None and not json.loads(box.kev_refresh.read_text())["sources"]


@pytest.fixture
def clock(monkeypatch):
    """The CISA refresh's clock, moved by the test."""
    at = [datetime.now(timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return at[0]
    monkeypatch.setattr(kev_refresh, "datetime", Clock)
    monkeypatch.setattr(kev_withdrawals, "datetime", Clock)
    return at


def _full_again(how, monkeypatch, box, released):
    if how == "unchanged":
        def not_modified(req):
            raise urllib.error.HTTPError(CISA, 304, "Not Modified", None, None)
        monkeypatch.setattr(kev_http, "_open", not_modified)
        assert refresh_from(box, (CISA,)).updated
    else:
        lagging = _cisa(monkeypatch, box, _PAD, released - DAY)
        assert lagging.failures[0].kind == "lagging"


@pytest.mark.parametrize("how", ["unchanged", "lagging"])
def test_any_answer_that_lists_the_cves_ends_the_count(box, monkeypatch, clock, how):
    start = clock[0]
    released = start - DAY
    assert _cisa(monkeypatch, box, _PAD, released).updated
    doc = json.loads(box.kev_catalog.read_text())
    box.kev_catalog.write_text(json.dumps({**doc, "etag": "v1"}))
    for n in range(1, 2 * KEV_STEADY_DAYS):
        clock[0] = start + n * DAY
        part = _cisa(monkeypatch, box, _PAD[200:], released + timedelta(hours=n))
        assert part.waiting and "(this is day 1," in part.failures[0].waiting.settles
        _full_again(how, monkeypatch, box, released)


def test_a_steady_cisa_correction_is_taken_past_a_mirror_that_stopped(box, monkeypatch, clock):
    """An older copy speaks for its own source only: a mirror that stopped
    syncing must not hold a correction back for good."""
    mirror = "https://mirror.example/kev.json"
    start, both = clock[0], (CISA, mirror)
    released = start - DAY
    assert _cisa(monkeypatch, box, _PAD, released, both).updated
    for n in range(KEV_STEADY_DAYS):
        clock[0] = start + n * DAY

        def open_(req, n=n):
            ids, when = ((_PAD[200:], released + timedelta(hours=n + 1)) if req.full_url == CISA
                         else (_PAD, released - DAY))
            return _Resp(json.dumps({"dateReleased": when.isoformat(),
                                     "vulnerabilities": [{"cveID": c} for c in ids]}).encode())
        monkeypatch.setattr(kev_http, "_open", open_)
        result = refresh_from(box, both)
        assert result.updated == (n == KEV_STEADY_DAYS - 1)


def test_the_sources_of_one_list_share_the_daily_allowance(box, monkeypatch, clock):
    other = "https://mirror.example/kev.json"
    released = clock[0] - DAY
    grown = [f"CVE-2026-{i}" for i in range(40)]
    assert _cisa(monkeypatch, box, _PAD, released).updated
    first = _PAD[15:] + grown[:15]
    assert _cisa(monkeypatch, box, first, released + timedelta(hours=1)).updated
    second = _PAD[25:] + grown
    result = _cisa(monkeypatch, box, second, released + timedelta(hours=2), (other, CISA))
    assert result.failures[0].waiting.cause == "allowance"
    assert "within a day" in result.failures[0].waiting.settles
    clock[0] += DAY
    assert _cisa(monkeypatch, box, second, released + timedelta(hours=2), (other, CISA)).updated


def test_a_smaller_list_is_not_taken_at_once(box, answer):
    answer(_corrected())
    smaller = {**_without(_corrected(), *_PAD[:5]), **_added_on("2026-12-30", 1)}
    assert "separate days" in answer(smaller).error


def test_an_entry_the_cache_holds_does_not_make_a_list_newer(box, answer):
    answer(_corrected())
    # Still holds the cache's newest entries; what it adds is old.
    other = {**_without(_corrected(), *_PAD[:5]), **_added_on("2020-01-01", 9)}
    assert "newer than the cached copy" in answer(other).error


def test_a_cve_listed_again_starts_its_wait_over(box, answer):
    answer(_corrected())
    new = {**_without(_corrected(), *_PAD[:200]), **_added_on("2026-12-30", 1)}
    for n in range(KEV_STEADY_DAYS - 1):
        assert answer(new, NOW + n * DAY).failed
    # One answer lists 100 of them again.
    back = {**new, **{c: _corrected()[c] for c in _PAD[:100]}}
    assert answer(back, NOW + (KEV_STEADY_DAYS - 2) * DAY).failed
    missing = json.loads(box.kev_refresh.read_text())["sources"][ENISA_URL]["missing"]
    assert set(missing) == set(_PAD[100:200])
    result = answer(new, NOW + (KEV_STEADY_DAYS - 1) * DAY)
    assert result.failed and "(this is day 1, so on 2027-01-07" in result.error


def test_days_counted_by_a_clock_that_was_ahead_do_not_count(box, answer):
    new = {**_without(_corrected(), *_PAD[:200]), **_added_on("2026-12-30", 1)}
    for n in range(1, KEV_STEADY_DAYS):
        answer(new, NOW + n * DAY)
    assert "(this is day 1," in answer(new, NOW).error


def test_recent_cves_come_along_only_within_the_allowance(box, answer):
    new = {**_without(_corrected(), *_PAD[:200]), **_added_on("2026-12-30", 1)}
    for n in range(KEV_STEADY_DAYS - 1):
        assert answer(new, NOW + n * DAY).failed
    last = NOW + (KEV_STEADY_DAYS - 1) * DAY
    box.kev_withdrawn.write_text(json.dumps({"withdrawn": {
        f"CVE-1999-{i}": {"source": ENISA_URL, "at": last.isoformat()} for i in range(17)}}))
    more = _without(new, *_PAD[200:203])  # 2 are left of 19
    result = answer(more, last)
    assert result.failed and "within a day" in result.error
    assert not answer(more, last + DAY).failed


def test_the_date_leaves_out_the_recent_cves_that_come_along(box, answer):
    new = {**_without(_corrected(), *_PAD[:200]), **_added_on("2026-12-30", 1)}
    for n in range(3):
        answer(new, NOW + n * DAY)
    more = _without(new, *_PAD[200:202])
    result = answer(more, NOW + 3 * DAY)
    assert "(this is day 4, so on 2027-01-03 if it stays so)" in result.error
    assert not answer(more, NOW + 4 * DAY).failed


def test_a_correction_beyond_the_days_allowance_says_within_a_day(box, answer):
    answer(_corrected())  # took 5 of today's
    box.kev_withdrawn.write_text(json.dumps({"withdrawn": {
        f"CVE-1999-{i}": {"source": ENISA_URL, "at": NOW.isoformat()} for i in range(10)}}))
    new = {**_without(_corrected(), *_PAD[:12]), **_added_on("2026-12-30", 20)}
    assert "within a day" in answer(new).error
    assert not answer(new, NOW + DAY).failed


def test_a_failed_cache_write_does_not_use_up_the_allowance(box, answer, monkeypatch):
    answer(_corrected())
    box.kev_withdrawn.unlink()  # that correction's own five
    new = {**_without(_corrected(), *_PAD[:15]), **_added_on("2026-12-30", 20)}

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(kev_withdrawals, "datetime", type("Clock", (datetime,), {
        "now": classmethod(lambda cls, tz=None: NOW)}))
    with monkeypatch.context() as m:
        m.setattr(kev_enisa, "atomic_write_text", full)
        assert answer(new).failed
    assert set(_PAD[:15]) <= set(load_withdrawals(box))  # recorded first, on purpose
    assert "Free space" in last_failure(box, ENISA_URL).advice
    assert not answer(new, NOW + timedelta(hours=1)).failed


@pytest.mark.parametrize("ahead", [{"newest_added": "2030-01-01"},
                                   {"fetched_at": "2030-01-01T00:00:00+00:00"}])
def test_a_cached_date_still_to_come_holds_nothing_back(box, answer, ahead):
    box.kev_enisa.write_text(json.dumps({**_cached(box), **ahead}))
    assert not answer(_corrected()).failed
    assert _cached(box)["newest_added"] == "2026-12-29"


# ---------- faults say what to do ----------

def test_a_withdrawals_file_that_cannot_be_written_is_never_to_be_removed(
        box, answer, monkeypatch):
    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(kev_withdrawals, "atomic_write_text", full)
    answer(_corrected())
    failure = last_failure(box, ENISA_URL)
    assert "Free space" in failure.advice and "keep the file" in failure.advice
    assert "remove" not in failure.why + failure.advice


def test_a_linked_cache_is_not_a_source_that_gave_no_list(box, answer):
    target = box.state / "elsewhere"
    box.kev_enisa.rename(target)
    box.kev_enisa.symlink_to(target)
    assert answer(_corrected()).failed
    failure = last_failure(box, ENISA_URL)
    assert failure.refused and "cannot be read" in failure.why
    check = _health(box)
    assert check.status == "warn" and "unreadable" in check.detail


@pytest.mark.parametrize("name", ["kev_refresh", "kev_withdrawn"])
def test_a_deeply_nested_record_is_a_state_error(box, answer, name):
    getattr(box, name).write_text("[" * 100_000)
    result = answer(_corrected())
    if name == "kev_refresh":
        assert not result.failed  # started afresh
    else:
        assert result.failed and "cannot read the KEV withdrawals" in result.error
    getattr(box, name).write_text("[" * 100_000)
    with pytest.raises((StateError, KevWithdrawalsError)):
        kev_corrections.last_failure(box, ENISA_URL)
        load_withdrawals(box)


def test_health_does_not_mention_an_outage_while_the_list_counts(box, answer):
    answer(_corrected())
    answer(urllib.error.URLError("no route"), NOW + DAY)
    assert "eu_kev" not in _health(box, NOW + DAY).detail


def test_health_shows_a_frozen_source_once_the_list_is_stale(box, answer):
    answer(_corrected())
    for n in range(1, 11):
        answer(_before(), NOW + n * DAY)
    check = _health(box, NOW + 10 * DAY)
    assert check.status == "warn" and "may be an older copy" in check.detail
    assert f"check what {ENISA_URL} serves" in check.detail
    assert "Nothing to do" not in check.detail


def test_health_shows_a_frozen_cisa_catalog(box, answer, monkeypatch, clock):
    box.config_file.write_text(yaml.safe_dump({"hostname": "box.example.com", "kev": {
        "sources": [CISA], "enisa": {"enabled": False}}}))
    start = clock[0]
    released = start - DAY
    _cisa(monkeypatch, box, _PAD, released)
    clock[0] = start + DAY
    _cisa(monkeypatch, box, _PAD[5:], released)
    check = _health(box, clock[0])
    assert check.status == "ok" and "cisa_kev still usable" in check.detail
    clock[0] = start + 10 * DAY
    _cisa(monkeypatch, box, _PAD[5:], released)
    check = _health(box, clock[0])
    assert check.status == "warn" and "cisa_kev not usable" in check.detail
    assert f"check what {CISA} serves" in check.detail
