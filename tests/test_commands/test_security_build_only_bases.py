# SPDX-License-Identifier: Apache-2.0
"""A project's build-only bases are scanned and alert; they never gate.

The deploy records which bases reach each built service's running image
(deploy state `runtime_bases`). Every other base the ledger approves is
scanned, and a quarantine-level finding there alerts, naming the base and
package, but stays out of the decisions, quarantine and headline. With no
record, nothing changes: no base is scanned."""
from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from boxmunge.commands import security_scan_core
from boxmunge.commands.deploy_steps import record_deploy_state
from boxmunge.commands.security_scan_core import scan_one_project
from boxmunge.cve.kev import KevCatalog
from boxmunge.cve.quarantine import is_quarantined
from boxmunge.cve.scan_state import read_scan_state
from boxmunge.state import read_state, write_state
from boxmunge.supply_chain.build_bases import runtime_base_refs
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from boxmunge.supply_chain.release_digests import ReleaseDigests, runtime_bases
from tests.test_commands.cve_helpers import finding, make_box, scan_result

NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)
CVE = "CVE-2026-4242"
WEB_ID = "sha256:" + "1" * 64
BUILDER = "docker.io/library/golang@sha256:" + "a" * 64
RUNTIME = "docker.io/library/python@sha256:" + "f" * 64


# --- which bases reach the running image -------------------------------------

@pytest.mark.parametrize("text,expected", [
    # A mount in the final stage can copy the mounted files in: runtime.
    ("FROM golang:1 AS b\nFROM python:3\nRUN --mount=type=bind,from=b,target=/m cp /m/a /a\n",
     {"python:3", "golang:1"}),
    ("FROM python:3\nRUN --mount=from=nginx:1,target=/m cp /m/x /x\n", {"python:3", "nginx:1"}),
    ("FROM python:3\nRUN --mount=type=cache,from=0,target=/c true\n", {"python:3", "0"}),
    # A mount in a stage the final stage never takes from stays build-only.
    ("FROM golang:1 AS b\nRUN --mount=from=rust:1,target=/r true\nFROM python:3\n", {"python:3"}),
    # ... but one it copies from carries its mounts along.
    ("FROM golang:1 AS b\nRUN --mount=from=rust:1,target=/r cp /r/x /x\n"
     "FROM python:3\nCOPY --from=b /x /x\n", {"python:3", "golang:1", "rust:1"}),
])
def test_run_mount_from_counts_as_runtime(text, expected):
    assert runtime_base_refs(text, {}, {}) == expected


def test_runtime_bases_per_built_service(tmp_path):
    (tmp_path / "Dockerfile").write_text("# syntax=docker/dockerfile:1\nFROM golang:1 AS b\n"
                                         "FROM python:3\nCOPY . .\n")
    target = SimpleNamespace(compose=SimpleNamespace(project_directory=tmp_path, cwd=tmp_path))
    services = {"web": {"build": {"context": "."}}, "db": {"image": "postgres:16"},
                "odd": {"build": {"context": ".", "dockerfile_inline": "ARG R\nFROM ${R}\n"}}}
    assert runtime_bases(target, services) == {"web": frozenset({"python:3"})}


def test_the_deploy_records_runtime_bases_and_drops_an_unknown_record(paths):
    known = ReleaseDigests({}, {}, runtime={"web": frozenset({"python:3"})})
    record_deploy_state(paths, "shop", "r1", None, digests=known, component="deploy")
    assert read_state(paths.project_deploy_state("shop"))["runtime_bases"] == {"web": ["python:3"]}
    record_deploy_state(paths, "shop", "r2", None, digests=ReleaseDigests({}, {}),
                        component="deploy")
    assert "runtime_bases" not in read_state(paths.project_deploy_state("shop"))


# --- the scan ------------------------------------------------------------------

def _entry(ref, image):
    repository, digest = image.split("@")
    return Entry(ref, repository, Approval(digest, "deploy", NOW), None, (), None, None)


@pytest.fixture
def box(tmp_path, monkeypatch, fake_containers):
    """'demo' (balanced) builds web on golang:1 (builder) and python:3 (final)."""
    paths = make_box(tmp_path, images={}, security={"posture": "balanced"})
    fake_containers.remove("demo")
    fake_containers.run("demo", "web", WEB_ID)
    update_ledger(paths, "demo", lambda _: Ledger("demo", {}, {"web": {
        "golang:1": _entry("golang:1", BUILDER), "python:3": _entry("python:3", RUNTIME)}}))
    paths.scanned = []
    paths.kev_in = set()

    def scan(ref, timeout):
        paths.scanned.append(ref)
        return scan_result(ref, [finding(CVE, pkg="openssh-client", fix="1:9.3")]
                           if ref in paths.kev_in else [])

    monkeypatch.setattr(security_scan_core, "scan_image", scan)
    return paths


def _record(paths, runtime):
    state = read_state(paths.project_deploy_state("demo"))
    write_state(paths.project_deploy_state("demo"), {**state, "runtime_bases": runtime})


def _scan(paths, **kw):
    alerts: list = []
    now = datetime.now(timezone.utc)
    kev = KevCatalog(frozenset({CVE}), now, now, "test")
    return scan_one_project(paths, "demo", kev=kev, alerts=alerts, **kw), alerts


def test_kev_in_a_build_only_base_alerts_and_does_not_quarantine(box):
    _record(box, {"web": ["python:3"]})
    box.kev_in = {BUILDER}
    scan, alerts = _scan(box)
    assert box.scanned == [WEB_ID, BUILDER]          # the runtime base is not scanned apart
    assert not is_quarantined("demo", box) and scan.headline is None
    assert [d.image_ref for d in scan.decisions] == [WEB_ID]
    assert scan.build_only_images == (BUILDER,) and scan.complete
    [alert] = alerts
    assert "build-only" in alert.title
    for text in ("golang:1", "service web", BUILDER, CVE, "openssh-client", "1 ", "fixed in 1:9.3",
                 "Nothing is quarantined"):
        assert text in alert.body
    state = read_scan_state(box.project_scan_state("demo"))
    assert [d["image_ref"] for d in state["decisions"]] == [WEB_ID]
    # The next scan finds nothing new: no repeat alert.
    _, again = _scan(box)
    assert again == []


def test_kev_in_the_running_image_still_gates(box):
    _record(box, {"web": ["python:3"]})
    box.kev_in = {WEB_ID}
    scan, _ = _scan(box, defer_new=True)
    assert scan.headline is not None and scan.headline[0].image_ref == WEB_ID


def test_no_record_scans_no_base(box):
    box.kev_in = {BUILDER}
    scan, alerts = _scan(box)
    assert box.scanned == [WEB_ID] and alerts == [] and scan.build_only_images == ()


def test_service_left_out_of_the_record_has_no_build_only_base(box):
    _record(box, {})
    box.kev_in = {BUILDER}
    _, alerts = _scan(box)
    assert box.scanned == [WEB_ID] and alerts == []


def test_a_build_only_base_that_fails_to_scan_is_a_warning_not_incomplete(box, monkeypatch):
    from boxmunge.cve.scanner import ScannerError
    _record(box, {"web": ["python:3"]})

    def scan(ref, timeout):
        if ref == BUILDER:
            raise ScannerError("boom")
        return scan_result(ref)
    monkeypatch.setattr(security_scan_core, "scan_image", scan)
    scan, alerts = _scan(box)
    assert scan.complete and alerts == []
    assert any("build-only base" in w and "boom" in w for w in scan.warnings)


def test_a_malformed_record_is_a_warning(box):
    _record(box, {"web": "python:3"})
    scan, alerts = _scan(box)
    assert box.scanned == [WEB_ID] and alerts == []
    assert any("runtime_bases is malformed" in w for w in scan.warnings)


# --- review follow-ups -----------------------------------------------------------

_TWO = "FROM golang:1 AS build\nFROM python:3 AS app\nFROM nginx:1\n"


def test_build_target_is_the_stage_the_build_ends_at():
    assert runtime_base_refs(_TWO, {}, {}) == {"nginx:1"}
    assert runtime_base_refs(_TWO, {}, {}, "App") == {"python:3"}
    with pytest.raises(ValueError, match="names no stage"):
        runtime_base_refs(_TWO, {}, {}, "missing")


def test_runtime_bases_honours_build_target_and_leaves_out_a_bad_one(tmp_path):
    (tmp_path / "Dockerfile").write_text(_TWO)
    target = SimpleNamespace(compose=SimpleNamespace(project_directory=tmp_path, cwd=tmp_path))
    services = {"app": {"build": {"context": ".", "target": "app"}},
                "bad": {"build": {"context": ".", "target": "nope"}}}
    assert runtime_bases(target, services) == {"app": frozenset({"python:3"})}


def test_an_unreadable_mount_is_refused_not_ignored(monkeypatch):
    from boxmunge.supply_chain import build_bases

    def broken(_):
        raise build_bases.csv.Error("bad quoting")
    monkeypatch.setattr(build_bases.csv, "reader", broken)
    text = "FROM python:3\nRUN --mount=from=rust:1,target=/r true\n"
    with pytest.raises(ValueError, match="cannot be read"):
        runtime_base_refs(text, {}, {})
    [line] = [b for b in build_bases.dockerfile_bases(text, {}, {}) if b.ref is None]
    assert line.via == "RUN --mount from" and "cannot be read" in line.why


def test_a_build_only_failure_never_stops_the_scan_record(box, monkeypatch):
    from boxmunge.commands import security_scan_build_only
    from boxmunge.state import StateError
    _record(box, {"web": ["python:3"]})
    box.kev_in = {BUILDER}
    _, first = _scan(box)
    assert len(first) == 1

    def fail(*a, **kw):
        raise StateError("grace record unreadable")
    monkeypatch.setattr(security_scan_core, "build_only_alert", fail)
    scan, alerts = _scan(box)
    assert alerts == [] and scan.record_error is None
    assert any("not judged" in w for w in scan.warnings)
    state = read_scan_state(box.project_scan_state("demo"))
    assert [d["image_ref"] for d in state["decisions"]] == [WEB_ID]
    assert state["build_only_alerted"]                     # kept: no repeat alert later
    monkeypatch.setattr(security_scan_core, "build_only_alert",
                        security_scan_build_only.build_only_alert)
    _, again = _scan(box)
    assert again == []


def test_a_scan_with_nothing_to_scan_keeps_the_alerted_findings(box, fake_containers):
    _record(box, {"web": ["python:3"]})
    box.kev_in = {BUILDER}
    _scan(box)
    fake_containers.remove("demo")
    scan, _ = _scan(box)
    assert scan.decisions == ()
    assert read_scan_state(box.project_scan_state("demo"))["build_only_alerted"]
