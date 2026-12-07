"""crowdsec-online: warns while CrowdSec's hub steps wait on its servers or the
unit stopped restarting; never an error (probes faked)."""
from __future__ import annotations

import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from boxmunge import crowdsec_online as online
from boxmunge.health_checks import crowdsec_online as check_mod
from boxmunge.health_checks.crowdsec_online import check_crowdsec_online
from boxmunge.paths import BoxPaths

T0 = datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc)
RUNNING = "ActiveState=active\nSubState=running\nResult=success\n"


def _show(stdout: str, rc: int = 0):
    def run(argv, timeout):
        assert argv[:2] == ["systemctl", "show"] and argv[-1] == "crowdsec"
        return subprocess.CompletedProcess(argv, rc, stdout, "")
    return run


@pytest.fixture
def paths(tmp_path: Path, monkeypatch) -> BoxPaths:
    monkeypatch.setattr(check_mod, "_cscli_installed", lambda: True)
    monkeypatch.setattr(check_mod, "capi_deferred", lambda: False)
    paths = BoxPaths(tmp_path)
    paths.upgrade_root.mkdir(mode=0o700)
    return paths


def test_ok_when_nothing_is_pending_and_the_unit_runs(paths) -> None:
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0)
    assert check.status == "ok"


def test_skipped_without_crowdsec(paths, monkeypatch) -> None:
    monkeypatch.setattr(check_mod, "_cscli_installed", lambda: False)
    assert check_crowdsec_online(paths, run=_show(RUNNING), now=T0).status == "skip"


def test_warns_with_what_is_pending_and_when_it_is_retried(paths) -> None:
    online.write(paths, online.failed(None, T0, online.RATE_LIMITED, "x: 403",
                                      ("hub-index", "collection:crowdsecurity/caddy")))
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0 + timedelta(minutes=5))
    assert check.status == "warn"
    assert "refresh CrowdSec's hub index, install the crowdsecurity/caddy collection" in check.detail
    assert "rate-limited" in check.detail and "after 2026-12-07 11:30 UTC" in check.detail
    assert "re-runs the installer" in check.detail
    later = check_crowdsec_online(paths, run=_show(RUNNING), now=T0 + timedelta(hours=2))
    assert later.status == "warn" and "now (the wait is over)" in later.detail


@pytest.mark.parametrize(("shown", "words"), [
    ("ActiveState=failed\nSubState=failed\nResult=exit-code\n", "failed (exit-code)"),
    ("ActiveState=activating\nSubState=auto-restart\nResult=exit-code\nNRestarts=4\n",
     "after 4 automatic restart(s) systemd waits longer each time, up to 1 hour, and never stops"),
])
def test_warns_when_the_unit_is_failed_or_waiting_to_restart(paths, shown, words) -> None:
    check = check_crowdsec_online(paths, run=_show(shown), now=T0)
    assert check.status == "warn" and words in check.detail


def test_the_unit_is_checked_without_root(paths, monkeypatch) -> None:
    def refuse(_paths):
        raise PermissionError("root's alone")
    monkeypatch.setattr(online, "read", refuse)
    failed = "ActiveState=failed\nSubState=failed\nResult=exit-code\n"
    assert check_crowdsec_online(paths, run=_show(failed), now=T0).status == "warn"
    assert check_crowdsec_online(paths, run=_show(RUNNING), now=T0).status == "skip"


def test_an_untrusted_record_directory_warns(paths) -> None:
    paths.upgrade_root.chmod(0o755)
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0)
    assert check.status == "warn" and "cannot be trusted" in check.detail


def test_an_unreadable_systemctl_answer_warns(paths) -> None:
    check = check_crowdsec_online(paths, run=_show("", rc=1), now=T0)
    assert check.status == "warn" and "did not give its state" in check.detail


def test_warns_while_the_central_api_registration_never_ran(paths, monkeypatch) -> None:
    monkeypatch.setattr(check_mod, "capi_deferred", lambda: True)
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0)
    assert check.status == "warn" and "not registered with its central API" in check.detail


def test_a_pending_registration_is_moot_once_the_placeholder_is_gone(paths, monkeypatch) -> None:
    online.write(paths, online.failed(None, T0, online.RATE_LIMITED, "x: 403", ("capi-register",)))
    monkeypatch.setattr(check_mod, "capi_deferred", lambda: False)   # registered by hand
    assert check_crowdsec_online(paths, run=_show(RUNNING), now=T0).status == "ok"
    monkeypatch.setattr(check_mod, "capi_deferred", lambda: True)
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0)
    assert check.status == "warn" and "register with CrowdSec's central API" in check.detail


def test_a_future_dated_record_shows_the_bounded_wait(paths) -> None:
    online.write(paths, online.failed(None, T0 + timedelta(days=365), online.NETWORK, "x",
                                      ("hub-index",)))
    check = check_crowdsec_online(paths, run=_show(RUNNING), now=T0)
    assert check.status == "warn" and "after 2026-12-08 10:00 UTC" in check.detail
