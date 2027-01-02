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


def _pushover(paths) -> None:
    paths.config_file.parent.mkdir(parents=True, exist_ok=True)
    paths.config_file.write_text("hostname: box.example.com\n"
                                 "pushover:\n  user_key: u\n  app_token: t\n")


@pytest.fixture
def sent(paths, monkeypatch):
    _pushover(paths)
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
    assert "DNS: every host resolves everywhere" in body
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


def test_a_reminder_time_later_than_now_is_due() -> None:
    alerted = {"hosts": ["example.com"], "at": (T0 + timedelta(days=400)).isoformat()}
    assert cert_watch._due(alerted, ["example.com"], T0)
    assert not cert_watch._due({**alerted, "at": T0.isoformat()}, ["example.com"], T0)


def test_an_undelivered_alert_is_sent_again_next_tick(paths, monkeypatch) -> None:
    _pushover(paths)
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
    _pushover(paths)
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


def test_a_malformed_host_record_starts_afresh_instead_of_crashing(paths, monkeypatch,
                                                                  sent) -> None:
    live(paths, "a", ["a.example.com"])
    probes(monkeypatch, {"a.example.com"})
    paths.cert_watch_state.write_text(
        '{"hosts": {"a.example.com": {"project": "a"}}, "alerted": {}}')
    watch_certificates(paths, now=T0)
    assert read_state(paths.cert_watch_state)["hosts"]["a.example.com"]["since"] == (
        T0.isoformat())


def test_a_host_that_recovers_and_fails_again_within_a_day_alerts_afresh(
        paths, monkeypatch, sent) -> None:
    live(paths, "shop", ["example.com"])
    failing = probes(monkeypatch, {"example.com"})
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    failing.clear()
    watch_certificates(paths, now=T0 + timedelta(minutes=20))
    failing.add("example.com")
    watch_certificates(paths, now=T0 + timedelta(minutes=25))
    watch_certificates(paths, now=T0 + timedelta(minutes=41))
    assert len(sent) == 2


def test_without_pushover_nothing_is_sent_built_or_logged(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    monkeypatch.setattr(cert_watch, "notify", lambda *a, **k: pytest.fail("sent"))
    monkeypatch.setattr(cert_watch, "_failing_body", lambda *a: pytest.fail("built"))
    warned = []
    monkeypatch.setattr(cert_watch, "log_warning", lambda *a, **k: warned.append(a))
    for minutes in (0, 20, 25):
        watch_certificates(paths, now=T0 + timedelta(minutes=minutes))
    assert warned == []
    assert "example.com" in read_state(paths.cert_watch_state)["hosts"]


def test_caddy_down_is_one_box_alert_not_one_per_project(paths, monkeypatch, sent) -> None:
    from boxmunge import cert_probe
    from boxmunge.cert_probe import UNREACHABLE, CertProbe
    live(paths, "a", ["a.example.com"])
    live(paths, "b", ["b.example.com"])
    monkeypatch.setattr(cert_probe, "probe_host", lambda h: CertProbe(
        h, UNREACHABLE, "nothing listens on 127.0.0.1:443 (is Caddy running?)"))
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    assert [t for t, _, _ in sent] == ["Caddy does not answer on 127.0.0.1:443"]


def test_a_certificate_close_to_expiry_alerts_once(paths, monkeypatch, sent) -> None:
    from boxmunge import cert_probe
    from boxmunge.cert_probe import VALID, CertProbe
    live(paths, "shop", ["example.com"])
    monkeypatch.setattr(cert_probe, "probe_host", lambda h: CertProbe(
        h, VALID, "trusted certificate, expires soon", "ZeroSSL ECC Domain Secure Site CA "
        "(ZeroSSL)", "2026-12-05T00:00:00Z", 5))
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=5))
    [(title, body, _)] = sent
    assert title == "shop: certificate expires within 14 days for example.com"
    assert "restart Caddy" in body
    assert check_certificates(paths).status == "warn"


def test_a_proxied_host_alert_mentions_the_cdn(paths, monkeypatch, sent) -> None:
    import yaml
    live(paths, "shop", ["example.com"])
    manifest = paths.project_manifest("shop")
    doc = yaml.safe_load(manifest.read_text())
    manifest.write_text(yaml.safe_dump({**doc, "proxied_hosts": ["example.com"]}))
    probes(monkeypatch, {"example.com"})
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    assert "/.well-known/acme-challenge/" in sent[0][1]


def test_a_damaged_record_is_reported_on_stderr(paths, capsys) -> None:
    paths.cert_watch_state.write_text('{"hosts": []}')
    watch_certificates(paths, now=T0)
    captured = capsys.readouterr()
    assert "starting it afresh" in captured.err and "afresh" not in captured.out


def test_a_dns_check_that_raises_is_reported_and_the_watch_carries_on(paths, monkeypatch,
                                                                       sent) -> None:
    live(paths, "shop", ["example.com"])
    live(paths, "zoo", ["zoo.example.com"])
    probes(monkeypatch, {"example.com", "zoo.example.com"})

    def boom(paths, hosts, **kw):
        raise UnicodeError("bad name")
    monkeypatch.setattr("boxmunge.dns_preflight.check_hosts", boom)
    watch_certificates(paths, now=T0)
    watch_certificates(paths, now=T0 + timedelta(minutes=16))
    assert len(sent) == 2
    assert all("DNS: the check itself failed (UnicodeError)" in body for _, body, _ in sent)
    assert set(read_state(paths.cert_watch_state)["hosts"]) == {"example.com",
                                                               "zoo.example.com"}
