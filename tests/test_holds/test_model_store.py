# SPDX-License-Identifier: Apache-2.0
"""The hold record: what is accepted, how it is stored, and that a record
that is not exactly boxmunge's is never taken for "no holds"."""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.holds import store
from boxmunge.holds.model import (
    PROJECT_SOURCES, SOURCES, Hold, HoldError, check_id, check_reason, parse_sources,
    who_from_env,
)

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)   # past: a future time is refused
WHO = {"sudo_user": "alice", "sudo_uid": 1001, "uid": 0}
ID = "01JF3Z8V4QK7W2M5N6P8R9S0TA"


def hold(**kw) -> Hold:
    base = dict(id=ID, reason="abuse report 42", project=None, sources=SOURCES, who=WHO,
                started_at=NOW)
    return Hold(**{**base, **kw})


@pytest.mark.parametrize("reason", [
    "", "   ", "x" * 301, "line\nbreak", "tab\there", "nul\x00", "esc\x1b[31m",
    "bidi \u202e override", "sep\u2028line", "zero\u200bwidth",
])
def test_hostile_reasons_are_refused(reason) -> None:
    with pytest.raises(HoldError):
        check_reason(reason)


def test_a_unicode_reason_of_the_maximum_length_is_kept_stripped() -> None:
    assert check_reason("  Ärger über ✓ " + "é" * 286) == "Ärger über ✓ " + "é" * 286
    assert len(check_reason("x" * 300)) == 300


@pytest.mark.parametrize("text", [
    "../../etc/passwd", "/opt/boxmunge/upgrade-root/holds.json", ID.lower(), ID + "\n",
    ID[:-1], ID[:-1] + "U", "", None, 7,
])
def test_an_id_that_is_a_path_or_not_a_ulid_is_refused(text) -> None:
    with pytest.raises(HoldError):
        check_id(text)


@pytest.mark.parametrize("text,project", [
    ("", None), ("journal,", None), ("journal,journal", None), ("journal;rm -rf /", None),
    ("JOURNAL", None), ("journal,\x1b[31m", None), ("journal", "myapp"),
    ("caddy,crowdsec", "myapp"), ("../x", None),
])
def test_junk_or_shared_sources_are_refused(text, project) -> None:
    with pytest.raises(HoldError):
        parse_sources(text, project)


def test_sources_default_to_what_the_scope_can_hold_in_a_fixed_order() -> None:
    assert parse_sources(None, None) == SOURCES
    assert parse_sources(None, "myapp") == PROJECT_SOURCES
    assert parse_sources("offsite,journal", None) == ("journal", "offsite")


def test_the_operator_comes_from_sudo_never_an_argument() -> None:
    assert who_from_env({"SUDO_USER": "alice", "SUDO_UID": "1001"}, 0) == WHO
    assert who_from_env({}, 0) == {"sudo_user": None, "sudo_uid": None, "uid": 0}
    for bad in ({"SUDO_USER": "alice; rm"}, {"SUDO_USER": "a", "SUDO_UID": "-1"},
                {"SUDO_USER": "\x1b"}):
        with pytest.raises(HoldError):
            who_from_env(bad, 0)


def test_a_record_round_trips_root_only_and_atomic(paths) -> None:
    h = hold().renewed(NOW + timedelta(days=1), WHO)
    store.save(paths, (h, hold(id="01JF3Z8V4QK7W2M5N6P8R9S0TB", project="myapp",
                                sources=("caddy",)).ended(NOW, WHO)))
    loaded = store.load(paths)
    assert loaded[0] == h and not loaded[1].open and loaded[1].project == "myapp"
    st = os.stat(store.record_path(paths))
    assert stat.S_IMODE(st.st_mode) == 0o600
    assert stat.S_IMODE(os.stat(paths.upgrade_root).st_mode) == 0o700


def test_no_record_means_no_hold(paths) -> None:
    assert store.load(paths) == ()


def _write(paths, text: str) -> None:
    paths.upgrade_root.mkdir(mode=0o700, exist_ok=True)
    store.record_path(paths).write_text(text)


@pytest.mark.parametrize("text", [
    "", "{}", "[]", "not json", '{"version": 1}', '{"version": 2, "holds": []}',
    '{"version": 1, "holds": {}}', '{"version": 1, "holds": [{}]}', "\ufeff{}",
])
def test_a_corrupt_record_is_an_error_never_no_holds(paths, text) -> None:
    _write(paths, text)
    with pytest.raises(store.HoldStateError):
        store.load(paths)


@pytest.mark.parametrize("change", [
    lambda d: d.update(id="../etc"), lambda d: d.update(reason="x\ny"),
    lambda d: d.update(sources=["journal", "bogus"]), lambda d: d.update(scope="world"),
    lambda d: d.update(scope={"project": "../x"}), lambda d: d.update(started_at="yesterday"),
    lambda d: d.update(started_at="2026-12-07T12:00:00"), lambda d: d.update(extra=1),
    lambda d: d.update(who={"sudo_user": "x"}), lambda d: d.update(renewed_at=NOW.isoformat()),
    lambda d: d.update(scope={"project": "myapp"}),     # a project hold with shared sources
    lambda d: d.update(reason=" padded "),
])
def test_an_entry_not_as_boxmunge_writes_it_is_refused(paths, change) -> None:
    doc = hold().to_doc()
    change(doc)
    _write(paths, json.dumps({"version": 1, "holds": [doc]}))
    with pytest.raises(store.HoldStateError):
        store.load(paths)


def test_a_duplicated_id_is_refused(paths) -> None:
    doc = hold().to_doc()
    _write(paths, json.dumps({"version": 1, "holds": [doc, doc]}))
    with pytest.raises(store.HoldStateError):
        store.load(paths)


def test_a_record_that_is_a_link_is_refused(paths, tmp_path) -> None:
    target = tmp_path / "elsewhere.json"
    target.write_text(json.dumps({"version": 1, "holds": []}))
    paths.upgrade_root.mkdir(mode=0o700)
    store.record_path(paths).symlink_to(target)
    with pytest.raises(store.HoldStateError):
        store.load(paths)


def test_a_record_directory_others_can_open_is_refused(paths) -> None:
    paths.upgrade_root.mkdir(mode=0o755)
    os.chmod(paths.upgrade_root, 0o755)
    with pytest.raises(store.HoldStateError):
        store.load(paths)


@pytest.mark.parametrize("field,value", [
    ("started_at", "9999-12-31T00:00:00+00:00"), ("started_at", "0001-01-01T00:00:00+01:00"),
    ("started_at", "2199-12-31T00:00:00+00:00"),            # in range, but in the future
    ("started_at", "2019-12-31T00:00:00+00:00"),
    ("renewed_at", "9999-12-31T23:59:59+00:00"),
    ("renewed_at", "2026-05-01T00:00:00+00:00"),            # before its start
])
def test_out_of_range_or_future_times_are_refused_not_crashed(paths, field, value) -> None:
    doc = hold().to_doc()
    doc[field] = value
    if field == "renewed_at":
        doc["renewed_by"] = WHO
    _write(paths, json.dumps({"version": 1, "holds": [doc]}))
    with pytest.raises(store.HoldStateError):
        store.load(paths)


@pytest.mark.parametrize("salt", [None, "", "00" * 15, "ZZ" * 16, "../" * 11])
def test_a_missing_or_bad_salt_is_refused(paths, salt) -> None:
    doc = hold().to_doc()
    doc["salt"] = salt
    _write(paths, json.dumps({"version": 1, "holds": [doc]}))
    with pytest.raises(store.HoldStateError):
        store.load(paths)


def test_an_end_before_the_renewal_is_refused(paths) -> None:
    doc = hold().to_doc()
    doc.update(renewed_at=(NOW + timedelta(days=2)).isoformat(), renewed_by=WHO,
               ended_at=(NOW + timedelta(days=1)).isoformat(), ended_by=WHO)
    _write(paths, json.dumps({"version": 1, "holds": [doc]}))
    with pytest.raises(store.HoldStateError):
        store.load(paths)
