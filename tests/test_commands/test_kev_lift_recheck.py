# SPDX-License-Identifier: Apache-2.0
"""A list refreshed while a scan runs counts for what the scan decides: a
quarantine is not lifted, nor a release let through, on the lists the scan
began with (commands.kev_withdrawal). Docker and Trivy are stubbed; the
refresh is a real one, made from inside the stubbed image scan."""
from __future__ import annotations

import fcntl
import json
from contextlib import nullcontext
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from boxmunge.commands import quarantine_gate as gate
from boxmunge.commands import security_regression_guard as guard
from boxmunge.commands import security_enforce, security_resume, security_scan_core
from boxmunge.commands.security_resume import security_resume_locked
from boxmunge.commands.security_scan_core import scan_one_project
from boxmunge.cve import kev_lock
# Imported before conftest's autouse stub replaces the module attribute.
from boxmunge.cve.kev import load_kev
from boxmunge.cve.kev_withdrawals import load_withdrawals
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.lock_file import LockFile
from boxmunge.release_target import production_target
from tests.test_commands.cve_helpers import CRIT, finding, scan_result
from tests.test_commands.test_autofix_urgent import CVE as PATCHED
from tests.test_commands.test_autofix_urgent import _box as autofix_box
from tests.test_commands.test_quarantine_gate import MANIFEST, Box, _lift
from tests.test_commands.test_security_kev_withdrawal import (  # noqa: F401 — box is a fixture
    _CVE, _catalog, _ids, _kev, _refresh, box,
)

DB = "postgres@sha256:" + "b" * 64
SINCE = f"listed as known-exploited after the scan began: {_CVE} (CISA KEV)"


def _during_the_scan(monkeypatch, paths, act) -> None:
    """The next image scan runs ``act`` before it answers with _CVE."""
    todo = [act]

    def scan(ref, timeout=None):
        if todo:
            todo.pop()()
        return scan_result(ref, [CRIT])
    monkeypatch.setattr(security_scan_core, "scan_image", scan)


def _listed_again(monkeypatch, paths):
    return lambda: _refresh(paths, monkeypatch, _ids(1400) + [_CVE])


def _down(paths) -> bool:
    return is_quarantined("demo", paths) and "compose_up" not in paths.docker.calls


def test_the_scan_keeps_a_quarantine_whose_cve_is_listed_again(box, monkeypatch) -> None:  # noqa: F811
    paths, _ = box
    _during_the_scan(monkeypatch, paths, _listed_again(monkeypatch, paths))
    result = scan_one_project(paths, "demo", kev=_kev(), alerts=[])
    assert _CVE not in load_withdrawals(paths)  # neither the scan nor the record names it
    assert _down(paths) and SINCE in str(result)


def _broken(paths, how: str):
    """The lists as they cannot be read; "lock" as a context held meanwhile."""
    if how == "catalog":
        paths.kev_catalog.write_text("{")
    elif how == "eu":
        paths.kev_enisa.write_text("{")
    else:
        lock = LockFile(paths.kev_lists_lock)
        assert lock.acquire(fcntl.LOCK_EX)
        return lock
    return nullcontext()


def _broken_at_the_recheck(monkeypatch, module, check: str, paths, how: str):
    """Whatever read the lists before found them well: only the recheck
    does not."""
    if how == "lock":
        return _broken(paths, how)
    real = getattr(module, check)
    monkeypatch.setattr(module, check, lambda *a, **k: (_broken(paths, how), real(*a, **k))[1])
    return nullcontext()


BROKEN = pytest.mark.parametrize(("how", "why"), [
    ("catalog", "the CISA KEV catalog cannot be read"), ("eu", "unreadable known-exploited cache"),
    ("lock", "has held")])


@BROKEN
def test_the_scan_keeps_it_when_the_lists_cannot_be_read(
        box, monkeypatch, how, why) -> None:  # noqa: F811
    paths, _ = box
    paths.kev_withdrawn.unlink()  # nothing else holds it
    monkeypatch.setattr(kev_lock, "WAIT_SECONDS", 0.1)
    with _broken_at_the_recheck(monkeypatch, security_enforce, "withdrawal_hold", paths, how):
        result = scan_one_project(paths, "demo", kev=_kev(), alerts=[])
    assert _down(paths) and why in str(result)


def test_without_a_change_the_scan_lifts(box, monkeypatch) -> None:  # noqa: F811
    paths, _ = box
    paths.kev_withdrawn.unlink()
    scan_one_project(paths, "demo", kev=_kev(), alerts=[])
    assert not is_quarantined("demo", paths)


def test_resume_judges_a_list_refreshed_during_its_scan(box, monkeypatch, capsys) -> None:  # noqa: F811
    paths, _ = box
    monkeypatch.setattr(security_resume, "load_kev", load_kev)
    _during_the_scan(monkeypatch, paths, _listed_again(monkeypatch, paths))
    assert security_resume_locked(paths, "demo") == 1
    assert _down(paths) and SINCE in capsys.readouterr().err
    assert security_resume_locked(paths, "demo") == 1  # and is judged by it when run again
    assert "after the scan began" not in capsys.readouterr().err


@BROKEN
def test_resume_keeps_it_when_the_lists_cannot_be_read(
        box, monkeypatch, capsys, how, why) -> None:  # noqa: F811
    paths, _ = box
    monkeypatch.setattr(security_resume, "load_kev", load_kev)
    monkeypatch.setattr(kev_lock, "WAIT_SECONDS", 0.1)
    with _broken_at_the_recheck(monkeypatch, security_resume, "listed_since", paths, how):
        assert security_resume_locked(paths, "demo") == 1
    assert _down(paths) and why in capsys.readouterr().err


def test_an_accepted_unreadable_catalog_is_not_asked_for_again(
        box, monkeypatch, capsys) -> None:  # noqa: F811
    """--accept-stale-kev went without the catalog; so does the recheck."""
    paths, _ = box
    monkeypatch.setattr(security_resume, "load_kev", load_kev)
    paths.kev_catalog.write_text("{")
    assert security_resume_locked(paths, "demo") == 1
    assert security_resume_locked(paths, "demo", accept_stale_kev=True) == 0
    assert not is_quarantined("demo", paths)


@pytest.fixture
def release(tmp_path, monkeypatch) -> Box:
    b = Box(tmp_path, monkeypatch)
    _catalog(b.paths, _ids(1400))
    b.findings[DB] = (CRIT,)
    return b


def _refresh_in(box_: Box, monkeypatch, *cves: str) -> None:
    plain, todo = box_._scan, [1]

    def scan(ref, timeout=None):
        if todo:
            todo.pop()
            _refresh(box_.paths, monkeypatch, _ids(1400) + list(cves))
        return plain(ref, timeout)
    monkeypatch.setattr(security_scan_core, "scan_image", scan)


BALANCED = {**MANIFEST, "security": {"posture": "balanced"}}


def test_the_deploy_gate_judges_a_list_refreshed_during_its_scan(release, monkeypatch) -> None:
    _refresh_in(release, monkeypatch, _CVE)
    with pytest.raises(gate.QuarantineRefused) as e:
        release.clear(BALANCED)
    assert SINCE in str(e.value) and "Deploy again" in str(e.value)


def test_the_lift_after_a_deploy_judges_a_list_refreshed_since(
        release, monkeypatch, capsys) -> None:
    clearance = release.clear(BALANCED)
    _refresh(release.paths, monkeypatch, _ids(1400) + [_CVE])
    rc, sent, _logged = _lift(release, monkeypatch, clearance)
    assert rc == 1 and sent == [] and is_quarantined("demo", release.paths)
    assert SINCE in capsys.readouterr().err


def test_the_lift_after_a_deploy_goes_without_a_catalog_as_accepted(
        release, monkeypatch) -> None:
    clearance = release.clear(BALANCED)
    release.paths.kev_catalog.write_text("{")
    assert _lift(release, monkeypatch, clearance)[0] == 1
    assert _lift(release, monkeypatch, replace(clearance, kev_accepted="unreadable"))[0] == 0


def test_a_cleared_release_still_lifts(release, monkeypatch) -> None:
    assert _lift(release, monkeypatch, release.clear(BALANCED))[0] == 0


@pytest.mark.deploy_guard
def test_the_deploy_guard_judges_a_list_refreshed_during_its_scan(release, monkeypatch) -> None:
    release.paths.project_quarantine_state("demo").unlink()
    monkeypatch.setattr(gate, "trivy_version_key", lambda **_kw: "2:db-1")
    _refresh_in(release, monkeypatch, _CVE)
    with pytest.raises(guard.SecurityRegressionRefused) as e:
        guard.guard_release(release.paths, production_target(release.paths, "demo"), BALANCED)
    assert SINCE in str(e.value) and "carries a known-exploited CVE" in str(e.value)


@pytest.mark.deploy_guard
@pytest.mark.parametrize("posture", ["balanced", "paranoid"])
def test_a_vulncheck_listing_made_during_the_guards_scan_counts_on_paranoid_only(
        release, monkeypatch, posture) -> None:
    release.paths.project_quarantine_state("demo").unlink()
    monkeypatch.setattr(gate, "trivy_version_key", lambda **_kw: "2:db-1")
    real = guard.listed_since
    monkeypatch.setattr(guard, "listed_since", lambda *a, **k: (
        release.paths.kev_vulncheck.write_text(json.dumps({
            "fetched_at": datetime.now(timezone.utc).isoformat(), "entries": [_CVE]})),
        real(*a, **k))[1])
    with nullcontext() if posture == "balanced" else pytest.raises(
            guard.SecurityRegressionRefused, match="VulnCheck"):
        guard.guard_release(release.paths, production_target(release.paths, "demo"),
                            {**MANIFEST, "security": {"posture": posture}})


@pytest.mark.deploy_guard
def test_the_deploy_guard_refuses_when_the_lists_cannot_be_read(release, monkeypatch) -> None:
    release.paths.project_quarantine_state("demo").unlink()
    monkeypatch.setattr(gate, "trivy_version_key", lambda **_kw: "2:db-1")
    monkeypatch.setattr(kev_lock, "WAIT_SECONDS", 0.1)
    with _broken(release.paths, "lock"), pytest.raises(guard.SecurityRegressionRefused) as e:
        guard.guard_release(release.paths, production_target(release.paths, "demo"), BALANCED)
    assert "has held" in str(e.value)


@pytest.mark.usefixtures("owner_session")
@pytest.mark.parametrize("listed", [True, False])
def test_the_lift_after_an_autofix_judges_a_list_refreshed_since(
        tmp_path, monkeypatch, listed) -> None:
    """The patch fixed its CVE; another one in the images was listed since."""
    other = "CVE-2026-0002"
    b = autofix_box(tmp_path, monkeypatch, "balanced")
    b.found.append(finding(other, pkg="zlib"))
    _catalog(b.paths, _ids(1400) + [PATCHED])
    b.scan()
    assert is_quarantined("demo", b.paths)
    _refresh(b.paths, monkeypatch, _ids(1400) + [PATCHED] + [other] * listed)
    [outcome] = b.run()
    assert outcome.ok and is_quarantined("demo", b.paths) is listed
    [(_title, body, priority)] = b.sent("Autofix patched")
    assert ("stays down" in body and other in body and PATCHED + " (" not in body) is listed
    assert priority == (1 if listed else 0)


@pytest.mark.usefixtures("owner_session")
def test_the_patched_cve_listed_since_does_not_hold_its_own_lift(tmp_path, monkeypatch) -> None:
    b = autofix_box(tmp_path, monkeypatch, "paranoid", listed=frozenset(), cvss=5.0)
    b.scan()
    assert is_quarantined("demo", b.paths)
    _catalog(b.paths, _ids(1400) + [PATCHED])
    [outcome] = b.run()
    assert outcome.ok and not is_quarantined("demo", b.paths)


def test_a_listing_policy_already_judged_does_not_hold_the_resume(box, monkeypatch) -> None:  # noqa: F811
    """VulnCheck's alone decides nothing on balanced: only what the scan did
    not know holds. CISA listing it since is news."""
    paths, _ = box
    monkeypatch.setattr(security_resume, "load_kev", load_kev)
    paths.kev_withdrawn.unlink()
    paths.kev_vulncheck.write_text(json.dumps({
        "fetched_at": datetime.now(timezone.utc).isoformat(), "entries": [_CVE]}))
    real = security_resume.listed_since
    monkeypatch.setattr(security_resume, "listed_since", lambda *a, **k: (
        _refresh(paths, monkeypatch, _ids(1400) + [_CVE]), real(*a, **k))[1])
    assert security_resume_locked(paths, "demo") == 1
    monkeypatch.setattr(security_resume, "listed_since", real)
    _catalog(paths, _ids(1400))
    assert security_resume_locked(paths, "demo") == 0
