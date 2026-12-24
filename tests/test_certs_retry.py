# SPDX-License-Identifier: Apache-2.0
"""certs retry: nothing to do when every host is issued; DNS preflight,
then a 15-minute cooldown, then a forced reload and up to two minutes of
watching, reporting each host issued or still failing with its last error."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from boxmunge import certs_retry, dns_preflight
from boxmunge.certs_retry import retry_locked
from boxmunge.commands.certs_cmd import cmd_certs, run_certs_retry
from boxmunge.dns_preflight import DnsReport, HostCheck, dns_pending
from boxmunge.docker import DockerError
from boxmunge.state import read_state, write_state
from tests.cert_helpers import TLS_ERROR, live, probes


@pytest.fixture
def reloads(monkeypatch):
    calls = []
    monkeypatch.setattr(certs_retry, "caddy_reload",
                        lambda caddy, state, *, force: calls.append(force))
    return calls


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


def _retry(paths, clock=None):
    clock = clock or Clock()
    return retry_locked("shop", paths, sleep=clock.sleep, clock=clock)


def test_every_host_issued_means_no_reload(paths, reloads, capsys) -> None:
    live(paths, "shop", ["example.com"])
    outcome = _retry(paths)
    assert (outcome.rc, reloads) == (0, [])
    assert "nothing to retry" in capsys.readouterr().out
    assert not paths.certs_retry_state.exists()


def test_a_missing_certificate_is_retried_and_reported_issued(paths, monkeypatch,
                                                              reloads, capsys) -> None:
    live(paths, "shop", ["example.com", "www.example.com"])
    failing = probes(monkeypatch, {"www.example.com"})
    clock = Clock()
    real_sleep = clock.sleep

    def sleep(seconds):          # issued after the first wait
        failing.clear()
        real_sleep(seconds)
    clock.sleep = sleep
    outcome = _retry(paths, clock)
    assert outcome.rc == 0 and reloads == [True]
    assert outcome.result()["all_issued"]
    out = capsys.readouterr().out
    assert "restarts in-flight issuance for every name on this box" in out
    assert "www.example.com: issued by R11 (Let's Encrypt)" in out
    record = read_state(paths.certs_retry_state)
    assert record["hosts"] == ["www.example.com"] and record["project"] == "shop"


def test_still_failing_after_two_minutes_names_the_last_error(paths, monkeypatch, reloads,
                                                              capsys) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    future = 4102444800   # 2100-01-01: logged after the reload
    log = "\n".join([TLS_ERROR % (1764403200, "example.com", "example.com"),
                     TLS_ERROR.replace("404", "503") % (future, "example.com", "example.com")])
    monkeypatch.setattr(certs_retry, "read_caddy_runtime_log", lambda minutes: log)
    clock = Clock()
    outcome = _retry(paths, clock)
    assert outcome.rc == 1 and clock.now >= certs_retry.POLL_FOR
    host = outcome.hosts[0]
    assert not host["issued"] and "503" in host["last_error"]["message"]
    captured = capsys.readouterr()
    assert "last error 2100-01-01T00:00:00Z" in captured.out
    assert "boxmunge tls-log shop" in captured.err


def test_an_error_from_before_the_reload_is_not_shown_as_current(paths, monkeypatch,
                                                                reloads) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    monkeypatch.setattr(certs_retry, "read_caddy_runtime_log",
                        lambda minutes: TLS_ERROR % (1764403200, "example.com", "example.com"))
    assert _retry(paths).hosts[0]["last_error"] is None


@pytest.mark.parametrize("last, whose", [("shop", "shop"), ("blog", "another project")])
def test_a_retry_within_the_cooldown_is_refused(paths, monkeypatch, reloads, capsys,
                                                last, whose) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    write_state(paths.certs_retry_state,
                {"at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
                 "project": last, "hosts": ["www.example.org"]})
    assert _retry(paths).rc == 1 and reloads == []
    err = capsys.readouterr().err
    assert f"retried on this box (for {whose}) less than 15 minutes ago" in err
    assert "blog" not in err
    assert "in 10 minute(s)" in err and "5 failed validations per name per hour" in err


def test_a_damaged_cooldown_record_refuses(paths, monkeypatch, reloads, capsys) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    write_state(paths.certs_retry_state, {"at": "yesterday"})
    assert _retry(paths).rc == 1 and reloads == []
    assert "remove the file to retry" in capsys.readouterr().err


def _dns_points_elsewhere(monkeypatch) -> None:
    def elsewhere(paths, hosts, lookup=None, **_):
        return DnsReport(("203.0.113.10",), "test", tuple(
            HostCheck(h, problems=(f"{h}: Cloudflare (1.1.1.1) returns A 198.51.100.7, "
                                   f"which is not this box",)) for h in hosts))
    monkeypatch.setattr(dns_preflight, "check_hosts", elsewhere)


def test_dns_pointing_elsewhere_refuses_before_the_cooldown(paths, monkeypatch, reloads,
                                                            capsys) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    _dns_points_elsewhere(monkeypatch)
    assert _retry(paths).rc == 1 and reloads == []
    err = capsys.readouterr().err
    assert "certs retry shop refused by the DNS preflight" in err
    assert "certs retry shop --dns-pending" in err and "--dry-run" not in err
    assert not paths.certs_retry_state.exists()

    monkeypatch.setattr(certs_retry, "read_caddy_runtime_log", lambda minutes: "")
    with dns_pending(True):
        _retry(paths)
    assert reloads == [True]


def test_a_failed_reload_fails_the_retry(paths, monkeypatch, capsys) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})

    def broken(*_a, **_k):
        raise DockerError("Caddy is not running")
    monkeypatch.setattr(certs_retry, "caddy_reload", broken)
    assert _retry(paths).rc == 1
    err = capsys.readouterr().err
    assert "the forced Caddy reload failed: Caddy is not running" in err
    assert "not counted against the cooldown" in err
    assert not paths.certs_retry_state.exists()


def test_names_from_caddys_local_ca_are_never_retried(paths, monkeypatch, reloads,
                                                     capsys) -> None:
    live(paths, "shop", ["shop.localhost"])
    probes(monkeypatch, {"shop.localhost"})
    assert _retry(paths).rc == 1 and reloads == []
    assert "nothing to retry" in capsys.readouterr().err


def test_a_project_not_deployed_is_refused(paths, capsys) -> None:
    assert _retry(paths).rc == 1
    assert "'shop' is not deployed" in capsys.readouterr().err


def test_the_command_takes_the_lock_and_rejects_other_subcommands(paths, monkeypatch,
                                                                  capsys) -> None:
    live(paths, "shop", ["example.com"])
    assert run_certs_retry("shop", paths) == 0
    with pytest.raises(SystemExit) as e:
        cmd_certs(["renew", "shop"])
    assert e.value.code == 2 and "unknown subcommand 'renew'" in capsys.readouterr().err


def test_the_cooldown_is_claimed_under_a_box_wide_lock(paths, monkeypatch, reloads) -> None:
    import fcntl
    import os
    import threading
    from boxmunge.lock_file import LockFile
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})
    monkeypatch.setattr(certs_retry, "read_caddy_runtime_log", lambda minutes: "")
    fd = LockFile(paths.certs_retry_lock).fd
    fcntl.flock(fd, fcntl.LOCK_EX)
    worker = threading.Thread(target=lambda: _retry(paths))
    worker.start()
    worker.join(timeout=0.5)
    assert worker.is_alive() and not paths.certs_retry_state.exists() and reloads == []
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)
    worker.join(timeout=10)
    assert reloads == [True] and paths.certs_retry_state.exists()
