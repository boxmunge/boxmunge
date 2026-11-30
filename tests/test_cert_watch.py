# SPDX-License-Identifier: Apache-2.0
"""The certificate watch: a production host without a valid certificate
for over 15 minutes is alerted once (with the DNS verdict), reminded daily,
and forgotten when it recovers; the health row says the same, read-only."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import cert_watch
from boxmunge.cert_watch import watch_certificates
from boxmunge.health_checks.certificates import check_certificates
from boxmunge.state import read_state
from tests.cert_helpers import live, probes

T0 = datetime(2026, 11, 29, 22, 23, tzinfo=timezone.utc)


@pytest.fixture
def sent(monkeypatch):
    alerts: list[tuple[str, str, int]] = []

    def notify(paths, title, body, *, component, project=None, priority=0):
        alerts.append((title, body, priority))
        return True
    monkeypatch.setattr(cert_watch, "notify", notify)
    return alerts


def test_a_host_is_alerted_only_after_the_grace(paths, monkeypatch, sent) -> None:
    live(paths, "shop", ["example.com", "www.example.com"])
    probes(monkeypatch, {"www.example.com"})
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=10))
    assert sent == []
    assert read_state(paths.cert_watch_state)["hosts"]["www.example.com"]["since"] == (
        T0.isoformat())
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    [(title, body, priority)] = sent
    assert title == "shop: no valid certificate for www.example.com" and priority == 1
    assert "(for 16 min)" in body
    assert "DNS: every host points only at this box" in body
    assert "boxmunge certs retry shop" in body


def test_one_alert_then_a_daily_reminder_and_a_new_host_alerts_afresh(paths, monkeypatch,
                                                                       sent) -> None:
    live(paths, "shop", ["example.com", "www.example.com"])
    failing = probes(monkeypatch, {"example.com"})
    for minutes in (0, 20, 25, 30):
        watch_certificates(paths, now=T0 + timedelta(minutes=minutes))
    assert len(sent) == 1
    failing.add("www.example.com")
    watch_certificates(paths, now=T0 + timedelta(minutes=35))
    watch_certificates(paths, now=T0 + timedelta(minutes=51))
    assert [t for t, _, _ in sent][-1] == ("shop: no valid certificate for example.com, "
                                            "www.example.com")
    watch_certificates(paths, now=T0 + timedelta(hours=10))
    assert len(sent) == 2
    watch_certificates(paths, now=T0 + timedelta(hours=25))
    assert len(sent) == 3


def test_an_undelivered_alert_is_sent_again_next_tick(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    tries = []
    monkeypatch.setattr(cert_watch, "notify", lambda *a, **k: tries.append(1) and False)
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    watch_certificates(paths, now=T0 + timedelta(minutes=21))
    assert len(tries) == 2


def test_recovery_drops_the_host_so_a_later_failure_starts_a_new_grace(paths, monkeypatch,
                                                                       sent) -> None:
    live(paths, "shop", ["example.com"])
    failing = probes(monkeypatch, {"example.com"})
    watch_certificates(paths, now=T0)
    failing.clear()
    watch_certificates(paths, now=T0 + timedelta(minutes=5))
    assert read_state(paths.cert_watch_state)["hosts"] == {}
    failing.add("example.com")
    watch_certificates(paths, now=T0 + timedelta(minutes=10))
    watch_certificates(paths, now=T0 + timedelta(minutes=20))
    assert sent == []


def test_the_health_row_warns_past_the_grace_and_never_errors(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com"])
    assert check_certificates(paths).status == "ok"
    probes(monkeypatch, {"example.com"})
    row = check_certificates(paths)
    assert row.status == "ok" and row.detail.startswith("pending")
    monkeypatch.setattr(cert_watch, "notify", lambda *a, **k: True)
    watch_certificates(paths, now=datetime.now(timezone.utc) - timedelta(minutes=30))
    row = check_certificates(paths)
    assert row.status == "warn"
    assert "example.com (shop)" in row.detail and "certs retry <project>" in row.detail


def test_local_ca_names_and_self_signed_boxes_are_not_watched(paths, monkeypatch,
                                                               sent) -> None:
    live(paths, "shop", ["shop.localhost", "example.com"])
    probes(monkeypatch, {"shop.localhost", "example.com"})
    assert cert_watch.production_hosts(paths) == [("example.com", "shop")]
    paths.caddyfile.write_text("{\n    local_certs\n}\n")
    assert cert_watch.production_hosts(paths) == []
    assert "not watched" in check_certificates(paths).detail
