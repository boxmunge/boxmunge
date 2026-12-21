# SPDX-License-Identifier: Apache-2.0
"""The cve-scan health check (audit B-11)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from boxmunge.cve.scan_state import NO_CONTAINER_REASON, write_scan_state
from boxmunge.health_checks.security import check_cve_scan_freshness
from tests.test_commands.cve_helpers import make_box

_NOW = datetime(2026, 10, 13, 12, 0, tzinfo=timezone.utc)


def _scanned(paths, project, *, hours_ago, unscanned=()):
    path = paths.project_scan_state(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_scan_state(path, decisions=(), scanned_at=_NOW - timedelta(hours=hours_ago),
                     unscanned=tuple(unscanned))


def test_fresh_complete_scans_are_ok(tmp_path):
    paths = make_box(tmp_path, projects=("aaa", "bbb"))
    _scanned(paths, "aaa", hours_ago=9)
    _scanned(paths, "bbb", hours_ago=30)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.name == "cve-scan" and result.status == "ok"


def test_stale_never_scanned_and_incomplete_projects_warn(tmp_path):
    paths = make_box(tmp_path, projects=("aaa", "bbb", "ccc", "ddd"))
    _scanned(paths, "aaa", hours_ago=9)
    _scanned(paths, "bbb", hours_ago=50)
    _scanned(paths, "ddd", hours_ago=2, unscanned=["image x:1: scan failed"])
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn"
    assert "bbb: last scanned 2d 2h ago" in result.detail
    assert "ccc: never scanned" in result.detail
    assert "ddd: last scan incomplete (image x:1: scan failed)" in result.detail
    assert "aaa" not in result.detail


def test_one_fresh_project_does_not_hide_a_stale_one(tmp_path):
    """The fleet view's max(scanned_at) hid stale projects (audit B-11)."""
    paths = make_box(tmp_path, projects=("aaa", "bbb"))
    _scanned(paths, "aaa", hours_ago=1)
    _scanned(paths, "bbb", hours_ago=100)
    assert check_cve_scan_freshness(paths, now=_NOW).status == "warn"


def test_unreadable_scan_state_warns(tmp_path):
    paths = make_box(tmp_path)
    path = paths.project_scan_state("demo")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{truncated")
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn" and "scan state unreadable" in result.detail


def test_health_report_includes_the_check():
    import inspect

    from boxmunge.commands import health_cmd
    assert '"check_cve_scan_freshness"' in inspect.getsource(health_cmd._checks)


def test_registered_but_never_deployed_project_is_not_never_scanned(tmp_path):
    """A project registered in state/projects.txt but never deployed has no
    images to scan, so "never scanned" could never clear."""
    paths = make_box(tmp_path, projects=("aaa",))
    with (paths.state / "projects.txt").open("a") as f:
        f.write("ghost\n")
    _scanned(paths, "aaa", hours_ago=1)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "ok", result.detail
    assert "all 1 deployed projects" in result.detail


def test_deployed_project_never_scanned_still_warns(tmp_path):
    paths = make_box(tmp_path, projects=("aaa", "bbb"))
    _scanned(paths, "aaa", hours_ago=1)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn" and "bbb: never scanned" in result.detail


def test_no_deployed_projects_is_ok(tmp_path):
    paths = make_box(tmp_path, projects=())
    (paths.state / "projects.txt").write_text("ghost\n")
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "ok" and "no projects deployed" in result.detail


def test_malformed_registry_line_warns_and_the_rest_are_still_checked(tmp_path):
    """A bad projects.txt line is named, and does not hide the valid projects."""
    paths = make_box(tmp_path, projects=("aaa", "bbb"))
    registry = paths.state / "projects.txt"
    registry.write_text("aaa\nBAD NAME\nbbb\n")
    _scanned(paths, "aaa", hours_ago=1)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn"
    assert f"{registry}:2" in result.detail
    assert "bbb: never scanned" in result.detail


_NO_CONTAINER = f"service 'app': {NO_CONTAINER_REASON}"


def _started(paths, project, *, hours_ago, first_hours_ago=None):
    from boxmunge.state import write_state
    path = paths.project_deploy_state(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"current_ref": "v1", "last_started_at": (_NOW - timedelta(hours=hours_ago)).isoformat()}
    if first_hours_ago is not None:
        doc["first_deployed_at"] = (_NOW - timedelta(hours=first_hours_ago)).isoformat()
    write_state(path, doc)


def test_stale_no_container_scan_says_it_predates_the_start_without_redeploy_advice(tmp_path):
    """The rehearsal: the project runs now; the row must not say it has no
    container or tell the operator to redeploy."""
    paths = make_box(tmp_path, projects=("aaa",))
    _scanned(paths, "aaa", hours_ago=3, unscanned=[_NO_CONTAINER])
    _started(paths, "aaa", hours_ago=2)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn"
    assert ("aaa: the last scan predates the last deploy or start (scanned 2026-10-13 "
            "09:00Z, started 2026-10-13 10:00Z; the nightly scan records it, or `boxmunge "
            "security scan` now)") in result.detail
    for gone in ("no container", "redeploy", "incomplete"):
        assert gone not in result.detail


def test_stale_scan_keeps_reasons_unrelated_to_a_missing_container(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    pull = "image 'x:1': registry unreachable"
    _scanned(paths, "aaa", hours_ago=3, unscanned=[_NO_CONTAINER, pull])
    _started(paths, "aaa", hours_ago=2)
    detail = check_cve_scan_freshness(paths, now=_NOW).detail
    assert f"now) and was incomplete then ({pull})" in detail
    assert "redeploy" not in detail


def test_incomplete_scan_after_the_last_start_still_names_its_reason(tmp_path):
    """Not running since its last start: the scan's own reason stands."""
    paths = make_box(tmp_path, projects=("aaa",))
    _started(paths, "aaa", hours_ago=3)
    _scanned(paths, "aaa", hours_ago=2, unscanned=[_NO_CONTAINER])
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn"
    assert f"aaa: last scan incomplete ({_NO_CONTAINER})" in result.detail


def test_complete_scan_from_before_the_last_start_stays_ok(tmp_path):
    """The deploy guard scanned the release it started."""
    paths = make_box(tmp_path, projects=("aaa",))
    _scanned(paths, "aaa", hours_ago=3)
    _started(paths, "aaa", hours_ago=1)
    assert check_cve_scan_freshness(paths, now=_NOW).status == "ok"


def test_a_nightly_redeploy_does_not_keep_a_missing_scan_pending(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    _started(paths, "aaa", hours_ago=1, first_hours_ago=200)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert "aaa: never scanned" in result.detail


def test_first_scan_on_a_young_box_is_pending_not_a_problem(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    _started(paths, "aaa", hours_ago=1, first_hours_ago=1)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert (result.status, result.detail) == ("warn", "waiting for the first scan tonight: aaa")


def test_never_scanned_says_what_records_a_scan(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    _started(paths, "aaa", hours_ago=40)
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn"
    assert ("aaa: never scanned (the nightly scan records it, or `boxmunge security scan` "
            "now)") in result.detail


def test_unreadable_deploy_state_is_named(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    _scanned(paths, "aaa", hours_ago=1)
    path = paths.project_deploy_state("aaa")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{truncated")
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn" and str(path) in result.detail


def test_an_unreadable_scan_state_stays_an_unreadable_row_not_a_crash(tmp_path):
    paths = make_box(tmp_path, projects=("aaa",))
    _started(paths, "aaa", hours_ago=1, first_hours_ago=1)
    scan = paths.project_scan_state("aaa")
    scan.parent.mkdir(parents=True, exist_ok=True)
    scan.mkdir()      # a directory where the file belongs: reading it is an OSError
    result = check_cve_scan_freshness(paths, now=_NOW)
    assert result.status == "warn" and "aaa: scan state unreadable" in result.detail


def test_never_scanned_does_not_follow_a_link(tmp_path):
    """A link at the scan-state name is not read through and is not "never scanned"."""
    from boxmunge.cve import scan_state
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    link = tmp_path / "scan.json"
    link.symlink_to(target)
    assert scan_state.never_scanned(link) is False
    assert scan_state.never_scanned(tmp_path / "missing.json") is True
