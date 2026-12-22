# SPDX-License-Identifier: Apache-2.0
"""Runtime bases of a plugin image gate an install; build-only bases alert."""
import os

import pytest

from boxmunge import plugin_runtime_base, root_health
from boxmunge.cve.exploited import ExploitedIndex, ExploitedSource
from boxmunge.cve.scanner import Finding, ScanResult, Severity
from boxmunge.supply_chain.build_bases import runtime_base_refs
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger
from tests.test_plugin_supply_chain import CVE, NEW, NOW, kev
from tests.test_plugin_supply_chain import scanner as scanner_fixture, source_plugin as plugin_fixture

scanner, source_plugin = scanner_fixture, plugin_fixture

BUILDER = 'docker.io/library/golang@sha256:' + 'a' * 64
RUNTIME = 'docker.io/library/python@sha256:' + 'f' * 64


# --- runtime_base_refs -----------------------------------------------------

@pytest.mark.parametrize("text,args,expected", [
    ("FROM python:3\nCOPY . .\n", {}, {"python:3"}),
    ("FROM golang:1 AS build\nRUN go build\nFROM python:3\n", {}, {"python:3"}),
    ("FROM golang:1 AS build\nFROM python:3\nCOPY --from=build /a /a\n", {}, {"python:3", "golang:1"}),
    ("FROM golang:1 AS build\nFROM python:3\nCOPY --from=0 /a /a\n", {}, {"python:3", "golang:1"}),
    ("FROM golang:1 AS build\nFROM build AS final\n", {}, {"golang:1"}),
    ("FROM debian:12 AS base\nFROM golang:1 AS build\nFROM base AS app\n", {}, {"debian:12"}),
    ("FROM golang:1 AS build\nFROM scratch\nCOPY --from=build /a /a\n", {}, {"golang:1"}),
    ("FROM golang:1 AS build\nFROM scratch\nCOPY . /a\n", {}, set()),
    ("FROM python:3\nCOPY --from=nginx:1 /etc /etc\n", {}, {"python:3", "nginx:1"}),
    ("FROM debian:12 AS tools\nFROM golang:1 AS build\nCOPY --from=tools /x /x\nFROM python:3\nCOPY --from=build /a /a\n",
     {}, {"python:3", "golang:1", "debian:12"}),
    ("ARG R=python:3\nFROM golang:1 AS build\nFROM ${R}\n", {}, {"python:3"}),
    ("ARG R=python:3\nFROM ${R}\n", {"R": "alpine:3"}, {"alpine:3"}),
    ("FROM --platform=linux/amd64 python:3 AS App\n", {}, {"python:3"}),
])
def test_runtime_base_refs(text, args, expected):
    assert runtime_base_refs(text, args, {}) == expected


def test_runtime_base_refs_refuses_what_it_cannot_expand():
    with pytest.raises(ValueError, match="no value"):
        runtime_base_refs("ARG R\nFROM ${R}\n", {}, {})
    with pytest.raises(ValueError, match="no FROM"):
        runtime_base_refs("RUN true\n", {}, {})


# --- the record ---------------------------------------------------------

@pytest.fixture
def trusted(monkeypatch):
    monkeypatch.setattr(root_health, "TRUSTED_UID", os.getuid())


def test_record_round_trips_and_keeps_few(paths, trusted):
    for n in range(6):
        plugin_runtime_base.record(paths, "dashboard", f"sha256:{n:064x}", [f"base{n}"])
    assert plugin_runtime_base.runtime_base(paths, "dashboard", f"sha256:{5:064x}") == (True, {"base5"})
    assert plugin_runtime_base.runtime_base(paths, "dashboard", f"sha256:{0:064x}") == (False, set())
    plugin_runtime_base.record(paths, "dashboard", "sha256:" + "9" * 64, [])
    assert plugin_runtime_base.runtime_base(paths, "dashboard", "sha256:" + "9" * 64) == (True, set())


def test_record_not_owned_by_root_is_refused(paths, monkeypatch):
    paths.state.mkdir(parents=True, exist_ok=True)
    (paths.state / "plugin-runtime-bases.json").write_text("{}")
    monkeypatch.setattr(root_health, "TRUSTED_UID", 0 if os.getuid() else 1)
    with pytest.raises(ValueError, match="not trusted"):
        plugin_runtime_base.runtime_base(paths, "dashboard", NEW)


# --- the policy ---------------------------------------------------------

@pytest.fixture
def two_bases(paths, source_plugin, trusted, monkeypatch):
    def entry(ref, repo, digest):
        return Entry(ref, repo, Approval(digest, 'deploy', NOW), None, (), None, None)
    bases = {'ui': {'golang:1': entry('golang:1', 'docker.io/library/golang', 'sha256:' + 'a' * 64),
                    'python:3': entry('python:3', 'docker.io/library/python', 'sha256:' + 'f' * 64)}}
    update_ledger(paths, 'dashboard', lambda _: Ledger('dashboard', {}, bases))
    monkeypatch.setattr('boxmunge.docker_containers.project_containers', lambda _: [])
    plugin_runtime_base.record(paths, 'dashboard', NEW, ['python:3'])


def _kev_in(monkeypatch, where):
    from boxmunge.commands import security_scan_core as core
    monkeypatch.setattr('boxmunge.cve.exploited.load_exploited', lambda *a, **kw:
                        ExploitedIndex({CVE: frozenset({ExploitedSource.CISA})}, {}))
    finding = Finding(CVE, Severity.CRITICAL, 'openssh-client', '1:9.2', None, 'test', None)
    monkeypatch.setattr(core, 'scan_image', lambda ref, **kw:
                        ScanResult(ref, (finding,) if ref == where else (), NOW, 'db'))


def test_kev_in_a_build_only_base_alerts_and_does_not_block(paths, two_bases, scanner, monkeypatch, capsys):
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    _kev_in(monkeypatch, BUILDER)
    scan = scan_plugin_image(paths, 'dashboard', NEW)
    assert BUILDER in scan.build_only_images and RUNTIME not in scan.build_only_images
    err = capsys.readouterr().err
    assert 'ALERT' in err and 'build-only base' in err and 'openssh-client' in err and CVE in err


def test_kev_in_the_runtime_base_blocks(paths, two_bases, scanner, monkeypatch):
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    _kev_in(monkeypatch, RUNTIME)
    with pytest.raises(ProjectScanError, match=r"recorded build base .*python.*\n.*" + CVE):
        scan_plugin_image(paths, 'dashboard', NEW)


def test_image_with_no_record_treats_every_base_as_runtime(paths, two_bases, scanner, monkeypatch):
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    _kev_in(monkeypatch, BUILDER)
    with pytest.raises(ProjectScanError, match=CVE):
        scan_plugin_image(paths, 'dashboard', 'sha256:' + 'd' * 64)


def test_fleet_scan_alerts_build_only_findings_by_package(paths, two_bases, scanner, monkeypatch):
    from boxmunge.commands.security_scan_core import scan_one_project
    from boxmunge.plugin_store import installed
    plugin_runtime_base.record(paths, 'dashboard', installed(paths)['dashboard'].release['image_id'], ['python:3'])
    _kev_in(monkeypatch, BUILDER)
    alerts = []
    scan_one_project(paths, 'dashboard', kev=kev(), alerts=alerts)
    assert len(alerts) == 1
    assert 'build-only' in alerts[0].title and 'openssh-client' in alerts[0].body and 'nothing is blocked' in alerts[0].body


def test_a_builder_the_final_stage_copies_from_gates(paths, two_bases, scanner, monkeypatch):
    """FROM scratch plus COPY --from a vulnerable builder: its files are in the image."""
    from boxmunge.commands.quarantine_gate import scan_plugin_image
    from boxmunge.commands.security_scan_inputs import ProjectScanError
    plugin_runtime_base.record(paths, 'dashboard', NEW,
                               sorted(runtime_base_refs("FROM golang:1 AS b\nFROM scratch\nCOPY --from=b /a /a\n", {}, {})))
    _kev_in(monkeypatch, BUILDER)
    with pytest.raises(ProjectScanError, match=CVE):
        scan_plugin_image(paths, 'dashboard', NEW)
