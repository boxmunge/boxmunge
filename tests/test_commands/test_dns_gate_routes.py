# SPDX-License-Identifier: Apache-2.0
"""The DNS preflight on prod-deploy, stage and promote: refused before
anything changes when a host does not point here, unless --dns-pending;
a dry run runs it too; a resumed promote is not checked again."""
from __future__ import annotations

import sys

import pytest

from boxmunge import cli, dns_preflight
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.dns_preflight import DnsReport, HostCheck, dns_pending
from boxmunge.paths import BoxPaths
from boxmunge.project_registry import add_project
from boxmunge.staged_release import load_slot
from tests.bundle_helpers import place_bundle
from tests.stage_helpers import V1, V2, prod_and_stage, staging_docker_off


@pytest.fixture
def dns_elsewhere(monkeypatch):
    """Every host checked returns the old hosting's A record; returns the
    hosts asked about."""
    asked: list[list[str]] = []

    def elsewhere(paths, hosts, lookup=None, **_):
        asked.append(list(hosts))
        return DnsReport(("203.0.113.10",), "test", tuple(
            HostCheck(h, problems=(f"{h}: Cloudflare (1.1.1.1) returns A 198.51.100.7, which "
                                   f"is not this box",)) for h in hosts))
    monkeypatch.setattr(dns_preflight, "check_hosts", elsewhere)
    return asked


def test_prod_deploy_is_refused_before_anything_changes(paths, dns_elsewhere,
                                                        capsys) -> None:
    add_project("myapp", paths)
    bundle = place_bundle(paths, timestamp=V1)
    with staging_docker_off() as docker:
        assert run_deploy("myapp", paths) == 1
        docker["up"].assert_not_called()
    assert bundle.exists() and not paths.project_manifest("myapp").exists()
    err = capsys.readouterr().err
    assert "prod-deploy myapp refused by the DNS preflight" in err
    assert "returns A 198.51.100.7" in err and "prod-deploy myapp --dns-pending" in err
    assert dns_elsewhere == [["myapp.example.com"]]


def test_prod_deploy_dry_run_runs_the_preflight(paths, dns_elsewhere, capsys) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    assert run_deploy("myapp", paths, dry_run=True) == 1
    assert "refused by the DNS preflight" in capsys.readouterr().err


def test_prod_deploy_with_dns_pending_goes_ahead(paths, dns_elsewhere, capsys) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with staging_docker_off(), dns_pending(True):
        assert run_deploy("myapp", paths) == 0
    err = capsys.readouterr().err
    assert "goes ahead (--dns-pending)" in err and "boxmunge certs retry myapp" in err


def test_a_redeploy_is_checked_too(paths, dns_elsewhere) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    with staging_docker_off():
        with dns_pending(True):
            assert run_deploy("myapp", paths) == 0
        assert run_deploy("myapp", paths, redeploy=True) == 1


def test_stage_checks_the_staging_hosts(paths, dns_elsewhere, capsys) -> None:
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1)
    place_bundle(paths, timestamp=V2)
    with staging_docker_off(), dns_pending(True):
        assert run_deploy("myapp", paths, ref=V1) == 0
    with staging_docker_off() as docker:
        docker["up"].reset_mock()
        assert run_stage("myapp", paths, ref=V2) == 1
        docker["up"].assert_not_called()
    assert dns_elsewhere[-1] == ["staging.myapp.example.com"]
    assert load_slot(paths, "myapp") is None
    assert "stage myapp refused by the DNS preflight" in capsys.readouterr().err


def test_promote_is_refused_and_staging_stays(paths, monkeypatch, capsys) -> None:
    prod_and_stage(paths)
    asked: list[list[str]] = []

    def elsewhere(paths_, hosts, lookup=None, **_):
        asked.append(list(hosts))
        return DnsReport(("203.0.113.10",), "test",
                         tuple(HostCheck(h, problems=(f"{h}: elsewhere",)) for h in hosts))
    monkeypatch.setattr(dns_preflight, "check_hosts", elsewhere)
    with staging_docker_off():
        assert run_promote("myapp", paths, dry_run=True) == 1
        assert run_promote("myapp", paths) == 1
    assert load_slot(paths, "myapp").state == "ready"
    assert asked == [["myapp.example.com"], ["myapp.example.com"]]
    assert "promote myapp refused by the DNS preflight" in capsys.readouterr().err
    with staging_docker_off(), dns_pending(True):
        assert run_promote("myapp", paths) == 0


@pytest.mark.parametrize("command", ["prod-deploy", "stage", "promote"])
def test_the_flag_is_accepted_and_reaches_the_command(command, paths, monkeypatch) -> None:
    from boxmunge.commands import deploy, promote_cmd, stage_cmd
    monkeypatch.setattr(BoxPaths.__init__, "__defaults__", (paths.root,))
    seen = []

    def run(*_a, **_k):
        seen.append(dns_preflight._CURRENT.get().given)
        return 0
    for module, name in [(deploy, "run_deploy"), (stage_cmd, "run_stage"),
                         (promote_cmd, "run_promote")]:
        monkeypatch.setattr(module, name, run)
    monkeypatch.setattr(sys, "argv", ["boxmunge", command, "myapp", "--dns-pending"])
    with pytest.raises(SystemExit) as e:
        cli.main()
    assert e.value.code == 0 and seen == [True]


def test_a_git_deploy_checks_the_hosts_of_the_commit_it_deploys(paths, tmp_path,
                                                                monkeypatch) -> None:
    import yaml

    from tests.git_helpers import commit, git
    from tests.git_project_helpers import git_project
    pdir, work = git_project(paths, tmp_path)
    before = git("rev-parse", "HEAD", cwd=pdir / "repo")
    manifest = yaml.safe_load((work / "manifest.yml").read_text())
    manifest["hosts"] = ["new.example.com"]
    commit(work, {"manifest.yml": yaml.safe_dump(manifest)}, "new host")
    asked: list[list[str]] = []
    monkeypatch.setattr(dns_preflight, "check_hosts", lambda paths_, hosts, **_: asked.append(
        list(hosts)) or DnsReport(("203.0.113.10",), "test", tuple(
            HostCheck(h, problems=(f"{h}: elsewhere",)) for h in hosts)))
    with staging_docker_off():
        assert run_deploy("myapp", paths) == 1
    assert asked == [["new.example.com"]]
    assert git("rev-parse", "HEAD", cwd=pdir / "repo") == before


def test_proxied_hosts_reach_the_check_staging_names_too(paths, monkeypatch) -> None:
    from tests.bundle_helpers import manifest_text
    seen: list[tuple[list[str], frozenset[str]]] = []

    def record(paths_, hosts, lookup=None, *, proxied=frozenset()):
        seen.append((list(hosts), proxied))
        return DnsReport(("203.0.113.10",), "test", tuple(HostCheck(h) for h in hosts))
    monkeypatch.setattr(dns_preflight, "check_hosts", record)
    add_project("myapp", paths)
    files = {"manifest.yml": manifest_text("myapp")
             + "proxied_hosts:\n  - myapp.example.com\n"}
    place_bundle(paths, timestamp=V1, files=files)
    place_bundle(paths, timestamp=V2, files=files)
    with staging_docker_off():
        assert run_deploy("myapp", paths, ref=V1) == 0
        assert run_stage("myapp", paths, ref=V2) == 0
    assert seen == [(["myapp.example.com"], frozenset({"myapp.example.com"})),
                    (["staging.myapp.example.com"],
                     frozenset({"staging.myapp.example.com"}))]
