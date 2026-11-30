# SPDX-License-Identifier: Apache-2.0
"""Alert storms (audit B-13, B-14), through the real scan + scan-state path."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
import yaml

from boxmunge.commands import security_actions, security_scan_core
from boxmunge.commands.security_actions import cmd_security_scan
from tests.test_commands.cve_helpers import scan_and_send
from boxmunge.cve.policy import Disposition, ProjectDecision
from boxmunge.cve.scan_state import write_scan_state
from boxmunge.cve.scanner import Severity
from tests.test_commands.cve_helpers import (
    Docker,
    Pushover,
    finding,
    make_box,
    scan_result,
    seed_quarantine,
)


@pytest.fixture
def stubs(monkeypatch, fake_containers):
    """Returns ``redeploy(c)``: each project's web container now runs the
    pulled image whose registry digest is ``sha256:<c * 64>``."""
    monkeypatch.setattr(security_actions, "refresh_db", lambda: None)
    Docker(monkeypatch)

    def redeploy(c: str) -> None:
        for name in ("demo", "aaa", "bbb", "ccc"):
            fake_containers.remove(name)
            fake_containers.run(name, "web", "sha256:" + c * 64,
                                repo_digests=(f"{name}-web@sha256:{c * 64}",))

    redeploy("a")
    return redeploy


def _scan_returns(monkeypatch, findings) -> None:
    monkeypatch.setattr(
        security_scan_core, "scan_image",
        lambda ref, timeout: scan_result(ref, findings),
    )


def test_mixed_dispositions_alert_once_across_daily_scans(tmp_path, monkeypatch, stubs):
    """Audit B-13: libperl relevant (AWAITING_FIX at strict's gate), perl-base
    gated (INFORMATIONAL) for the same CVE. Day 1 alerts; days 2 and 3 do not."""
    paths = make_box(tmp_path, security={"posture": "strict", "runtimes": ["python"]})
    pushover = Pushover(monkeypatch, paths)
    _scan_returns(monkeypatch, [finding("CVE-2026-57433", pkg="libperl5.36"),
                                finding("CVE-2026-57433", pkg="perl-base")])
    scan = scan_and_send(paths, "demo")
    assert {fd.finding.package: fd.disposition for fd in scan.decisions[0].findings} == {
        "libperl5.36": Disposition.AWAITING_FIX, "perl-base": Disposition.INFORMATIONAL}
    day1 = pushover.titles()
    assert sum("no fix yet" in t for t in day1) == 1
    for _ in range(2):
        pushover.clear()
        scan_and_send(paths, "demo")
        assert pushover.sent == []


def test_digest_change_does_not_re_alert(tmp_path, monkeypatch, stubs):
    """Audit B-14: 40 unchanged informational findings, new image digest."""
    paths = make_box(tmp_path)
    pushover = Pushover(monkeypatch, paths)
    _scan_returns(monkeypatch, [finding(f"CVE-2026-1{i:04d}", sev=Severity.LOW)
                                for i in range(40)])
    scan_and_send(paths, "demo")
    assert len(pushover.sent) == 1  # one digest on the first scan
    pushover.clear()
    stubs("b")
    scan_and_send(paths, "demo")
    assert pushover.sent == []


def test_host_suppression_expiry_alerts_once_per_fleet_run(tmp_path, monkeypatch, stubs):
    paths = make_box(tmp_path, projects=("aaa", "bbb", "ccc"))
    pushover = Pushover(monkeypatch, paths)
    _scan_returns(monkeypatch, [])
    # One fixed clock for the run and the records: not the wall clock, which
    # a run near 00:00 UTC reads on two different dates.
    now = datetime(2030, 1, 15, 3, tzinfo=timezone.utc)
    today, yesterday = now.date(), now - timedelta(days=1)
    monkeypatch.setattr(security_scan_core, "_now", lambda: now)
    monkeypatch.setattr(security_scan_core, "_today", lambda: today)
    # Every project's prior scan was yesterday, while the suppression applied.
    for name in ("aaa", "bbb", "ccc"):
        paths.project_scan_state(name).parent.mkdir(parents=True, exist_ok=True)
        write_scan_state(paths.project_scan_state(name), scanned_at=yesterday, decisions=(
            ProjectDecision(name, f"{name}-web:1", (), False, False, yesterday),
        ))
    paths.host_suppressions.write_text(yaml.safe_dump({"suppressions": [{
        "cve": "CVE-2026-0007", "until": today.isoformat(), "reason": "r",
        "reviewed_by": "ops", "added": (today - timedelta(days=30)).isoformat(),
    }]}))
    assert cmd_security_scan([], paths) == 0
    host = [t for t in pushover.titles() if "host suppression expired" in t]
    assert len(host) == 1
    assert host[0].endswith("] CVE-2026-0007 host suppression expired — no project affected")
    assert not [t for t in pushover.titles() if "project suppression expired" in t]


def test_quarantined_project_rescan_is_silent(tmp_path, monkeypatch, stubs):
    """A project that stays quarantined is not re-alerted every day."""
    paths = make_box(tmp_path)
    pushover = Pushover(monkeypatch, paths)
    _scan_returns(monkeypatch, [finding()])
    scan_and_send(paths, "demo")
    assert [p for _, _, p in pushover.sent] == [1]
    pushover.clear()
    seed_quarantine(paths)
    scan_and_send(paths, "demo")
    assert pushover.sent == []

