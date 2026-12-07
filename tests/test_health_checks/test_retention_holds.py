# SPDX-License-Identifier: Apache-2.0
"""retention-holds: warns while a hold is open, alerts once a day past 90 days."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge.health_checks import retention_holds
from boxmunge.holds import store
from boxmunge.holds.model import Hold

START = datetime(2026, 9, 1, tzinfo=timezone.utc)
WHO = {"sudo_user": "alice", "sudo_uid": 1001, "uid": 0}
ID = "01JF3Z8V4QK7W2M5N6P8R9S0TA"


@pytest.fixture
def sent(monkeypatch) -> list[tuple]:
    out: list[tuple] = []
    monkeypatch.setattr(retention_holds, "notify",
                        lambda paths, title, body, **kw: out.append((title, body, kw)) or True)
    return out


def _hold(paths, **kw) -> Hold:
    h = Hold(ID, "case about secretproj", kw.pop("project", None),
             kw.pop("sources", ("journal",)), WHO, START, **kw)
    store.save(paths, (h,))
    return h


def test_no_hold_is_ok(paths) -> None:
    assert retention_holds.check_retention_holds(paths).status == "ok"


def test_an_open_hold_warns_with_its_id_and_age_and_no_reason(paths) -> None:
    _hold(paths, project="secretproj", sources=("caddy",))
    check = retention_holds.check_retention_holds(paths, now=START + timedelta(days=12))
    assert check.status == "warn" and ID in check.detail and "12 d" in check.detail
    assert "secretproj" not in check.detail and "NOT RENEWED" not in check.detail


def test_past_90_days_it_warns_loudly_and_alerts_once_a_day(paths, sent) -> None:
    _hold(paths)
    now = START + timedelta(days=91)
    check = retention_holds.alert_retention_holds(paths, now=now)
    assert check.status == "warn" and "NOT RENEWED IN 90 DAYS" in check.detail
    assert f"sudo boxmunge-server hold renew {ID}" in check.detail
    (title, body, kw) = sent[0]
    assert f"sudo boxmunge-server hold renew {ID}." in body
    assert f"sudo boxmunge-server hold end {ID}." in body
    assert "91 d" in body and "secretproj" not in body and kw["priority"] == 0
    retention_holds.alert_retention_holds(paths, now=now + timedelta(hours=23))
    assert len(sent) == 1
    retention_holds.alert_retention_holds(paths, now=now + timedelta(hours=25))
    assert len(sent) == 2


def test_an_undelivered_alert_is_tried_again(paths, monkeypatch) -> None:
    tries: list[str] = []
    monkeypatch.setattr(retention_holds, "notify",
                        lambda *a, **kw: tries.append("x") and False)
    _hold(paths)
    now = START + timedelta(days=95)
    retention_holds.alert_retention_holds(paths, now=now)
    retention_holds.alert_retention_holds(paths, now=now + timedelta(minutes=5))
    assert len(tries) == 2


def test_a_renewed_hold_is_not_overdue(paths, sent) -> None:
    _hold(paths, renewed_at=START + timedelta(days=60), renewed_by=WHO)
    check = retention_holds.alert_retention_holds(paths, now=START + timedelta(days=100))
    assert check.status == "warn" and "NOT RENEWED" not in check.detail and sent == []


def test_an_unreadable_record_warns_and_alerts(paths, sent) -> None:
    paths.upgrade_root.mkdir(mode=0o700)
    store.record_path(paths).write_text("garbage")
    check = retention_holds.alert_retention_holds(paths)
    assert check.status == "warn" and "prunes nothing" in check.detail
    assert sent and "cannot be read" in sent[0][0]


def test_it_is_registered_and_never_an_error(paths) -> None:
    from boxmunge.commands.health_cmd import _checks
    assert "retention-holds" in [name for name, _ in _checks(paths)]
