# SPDX-License-Identifier: Apache-2.0
"""Adoption's pending list (backup_adopt): MAX_PENDING places shared fairly
among projects, each keeping its newest snapshots, so a project with a few
real snapshots never loses them to another's bulk, and what had no room is
said plainly, counted in the record and named by the health check."""
from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from boxmunge import backup_adopt, backup_sign_entry, ssh_signing
from boxmunge.backup_adopt import (
    APPLY_BUDGET, MAX_PENDING, SIGN_RESERVE, _shares, adopt_at_upgrade, dropped, pending,
    retry_pending,
)
from boxmunge.backup_signing_key import ensure
from boxmunge.root_record import RecordError, read_json, write_json

OLD = "0.12.3+abc1234"
BULK = [f"bulk{i:02d}" for i in range(1, 21)]
SMALL = "vault"
BASE = datetime(2026, 1, 1)


@pytest.fixture
def box(paths, monkeypatch):
    paths.config_file.write_text("hostname: box.example.com\nadmin_email: a@example.com\n")
    ensure(paths)
    monkeypatch.setattr(backup_adopt, "running_as_root", lambda: True)
    monkeypatch.setattr(backup_sign_entry, "running_as_root", lambda: True)
    return paths


def _name(project: str, minutes: int) -> str:
    return f"{project}-{BASE + timedelta(minutes=minutes):%Y-%m-%dT%H%M%S}.tar.gz.age"


def _snaps(paths, project: str, count: int, data: bytes = b"x") -> list[str]:
    """`count` unsigned snapshots of `project`, oldest first."""
    backups = paths.project_backups(project)
    backups.mkdir(parents=True)
    names = [_name(project, i) for i in range(count)]
    for name in names:
        (backups / name).write_bytes(data)
    return names


def test_shares_fill_the_cap_smallest_demand_first() -> None:
    assert _shares({}, 10) == {}
    assert _shares({"a": 3, "b": 4}, 10) == {"a": 3, "b": 4}
    assert _shares({"a": 2, "b": 500, "c": 500}, 100) == {"a": 2, "b": 49, "c": 49}
    assert _shares({"a": 10, "b": 10, "c": 10}, 10) == {"a": 3, "b": 3, "c": 4}
    assert _shares({"a": 1, "b": 1}, 0) == {"a": 0, "b": 0}
    shares = _shares({f"p{i}": 500 for i in range(30)} | {"z": 1}, MAX_PENDING)
    assert sum(shares.values()) == MAX_PENDING and shares["z"] == 1


def test_a_small_project_keeps_its_snapshots_beside_bulk_ones(box, monkeypatch) -> None:
    """The rehearsal's box: 20 projects of 500 snapshots each, named before
    a small project with 2 real ones. Nothing is signed in time (budget 0),
    so all 10002 compete for the 5000 places."""
    for project in BULK:
        _snaps(box, project, 500)
    real = _snaps(box, SMALL, 2, b"age-encryption.org/v1\n" + b"r" * 3000)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0)
    lines = adopt_at_upgrade(box, OLD)

    record = read_json(box, box.adopt_pending, "x")
    assert sorted(record[SMALL]["files"]) == real and "dropped" not in record[SMALL]
    assert sum(len(e["files"]) for e in record.values()) == MAX_PENDING == 5000
    # 4998 places for 20 projects, smallest share first: two get 249, the rest 250.
    expected = {p: 251 if p in ("bulk01", "bulk02") else 250 for p in BULK}
    assert dropped(box) == expected and sum(expected.values()) == 5002
    assert pending(box) == {p: 500 - n for p, n in expected.items()} | {SMALL: 2}
    newest = [_name("bulk20", i) for i in range(499, 499 - 250, -1)]
    assert sorted(record["bulk20"]["files"]) == sorted(newest)

    text = "\n".join(t for t, w in lines if w)
    listed = ", ".join(f"{p} {n}" for p, n in sorted(expected.items()))
    assert (f"Not queued: 5002 snapshot(s) of 20 project(s) ({listed}) were not queued for "
            f"adoption because the pending list holds at most 5000; the newest of each project "
            f"are queued. The rest stay unsigned: restoring one needs `restore <project> "
            f"<snapshot> --allow-unsigned`") in text
    assert "older" not in text and "past the 5000" not in text and SMALL not in listed


def test_the_dropped_counts_last_while_the_retry_does(box, monkeypatch) -> None:
    """The retry never drops more; once nothing waits, the record (and the
    health check's line about what had no room) is gone."""
    monkeypatch.setattr(backup_adopt, "MAX_PENDING", 3)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0)
    a, b = _snaps(box, "aaa", 4), _snaps(box, "bbb", 1)
    adopt_at_upgrade(box, OLD)
    assert pending(box) == {"aaa": 2, "bbb": 1} and dropped(box) == {"aaa": 2}
    record = read_json(box, box.adopt_pending, "x")
    assert sorted(record["aaa"]["files"]) == a[2:]          # the newest two

    record["aaa"]["files"] = {}                              # say aaa's were adopted
    record["aaa"]["why"] = "x"
    write_json(box, box.adopt_pending, record, "x")
    report = retry_pending(box)
    assert report is not None and [n for _p, n, _d in report.adopted] == b
    assert read_json(box, box.adopt_pending, "x") == {}
    assert dropped(box) == {} and retry_pending(box) is None


def test_a_retry_carries_the_dropped_count_of_a_project_still_waiting(box,
                                                                      monkeypatch) -> None:
    monkeypatch.setattr(backup_adopt, "MAX_PENDING", 2)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0)
    _snaps(box, "aaa", 3)
    adopt_at_upgrade(box, OLD)
    monkeypatch.setattr(backup_adopt, "RETRY_BUDGET", 0)    # it reaches nothing this run
    retry_pending(box)
    assert pending(box) == {"aaa": 2} and dropped(box) == {"aaa": 1}


@pytest.mark.parametrize("entry", [
    {"files": {}},                                                  # nothing left to say
    {"files": {"n": [1, 2, 3, 4]}, "dropped": -1},
    {"files": {"n": [1, 2, 3, 4]}, "dropped": True},
    {"files": {"n": [1, 2, 3, 4]}, "extra": 1},                     # an unknown field
])
def test_a_record_entry_out_of_form_is_refused(box, entry) -> None:
    write_json(box, box.adopt_pending,
               {"aaa": {"why": "busy", "at": "2026-01-01T00:00:00Z", **entry}}, "x")
    with pytest.raises(RecordError, match="repair or remove the file"):
        pending(box)


def test_out_of_time_says_how_much_time_adoption_had(box, monkeypatch) -> None:
    assert (APPLY_BUDGET, SIGN_RESERVE) == (120, 2 * ssh_signing.TIMEOUT + 10)
    _snaps(box, "aaa", 1)
    monkeypatch.setattr(backup_adopt, "APPLY_BUDGET", 0)
    text = "\n".join(t for t, _w in adopt_at_upgrade(box, OLD))
    assert (f"the time left for adoption ({APPLY_BUDGET - SIGN_RESERVE} of the upgrade's "
            f"{APPLY_BUDGET} s, after {SIGN_RESERVE} s kept for signing the last file) "
            f"ran out") in text
    assert "the upgrade's 120 s for adoption ran out" not in text
