# SPDX-License-Identifier: Apache-2.0
"""cert_state and caddy-status: each served host's certificate, the lock
of an obtain in progress, and the last error, each failing on its own."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge import cert_state
from boxmunge.cert_state import (
    ISSUED, NOT_ISSUED, OBTAINING, host_states, last_error, lock_name, served_hosts,
)
from boxmunge.commands import caddy_status
from boxmunge.docker import DockerError
from boxmunge.domain_index import collect
from tests.cert_helpers import TLS_ERROR, TLS_OBTAINED, live, probes
from tests.test_domain_index import deploy, stage


def test_lock_names_follow_certmagic() -> None:
    assert lock_name("Example.com") == "issue_cert_example.com.lock"
    assert lock_name("*.example.com") == "issue_cert_wildcard_.example.com.lock"


def test_only_hosts_with_a_live_site_are_served(paths) -> None:
    live(paths, "shop", ["example.com"])
    deploy(paths, "blog", ["blog.example.org"])         # no site file
    stage(paths, "shop", ["example.com"])
    assert [(h.host, h.environment) for h in served_hosts(paths)] == [
        ("example.com", "production"), ("staging.example.com", "staging")]


def _run(stdout: str, stderr: str = "", rc: int = 1):
    def run(cmd, **_kwargs):
        assert cmd[:4] == ["docker", "exec", "boxmunge-caddy", "stat"]
        return subprocess.CompletedProcess(cmd, rc, stdout, stderr)
    return run


def test_a_fresh_lock_means_obtaining_a_stale_one_does_not(monkeypatch) -> None:
    monkeypatch.setattr(cert_state, "run_bounded", _run(
        "1000 /data/caddy/locks/issue_cert_a.example.com.lock\n"
        "900 /data/caddy/locks/issue_cert_b.example.com.lock\n",
        "stat: can't stat '/data/caddy/locks/issue_cert_c.example.com.lock': "
        "No such file or directory\n"))
    found = cert_state.lock_refreshed(["a.example.com", "b.example.com", "c.example.com"],
                                      now=1010)
    assert found == {"a.example.com": 1000.0, "b.example.com": None, "c.example.com": None}


def test_a_docker_failure_listing_locks_is_an_error(monkeypatch) -> None:
    monkeypatch.setattr(cert_state, "run_bounded", _run(
        "", "Error response from daemon: container boxmunge-caddy is not running\n"))
    with pytest.raises(DockerError, match="is not running"):
        cert_state.lock_refreshed(["a.example.com"])


def test_the_last_error_is_dropped_once_a_certificate_was_obtained() -> None:
    entries = [{"msg": "could not get certificate from issuer", "level": "error",
                "error": "boom", "problem": None, "ts": "t1"},
               {"msg": "certificate obtained successfully", "level": "info", "error": None,
                "problem": None, "ts": "t2"}]
    assert last_error(entries) is None
    assert last_error(entries[:1]) == {"ts": "t1", "message": "boom"}


def _states(paths, read_log):
    index = collect(paths)
    return host_states(paths, served_hosts(paths, index), index, read_log)


def test_a_missing_certificate_shows_lock_and_last_error(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com", "www.example.com"])
    live(paths, "blog", ["blog.example.org"])
    probes(monkeypatch, {"www.example.com", "blog.example.org"})
    monkeypatch.setattr(cert_state, "lock_refreshed",
                        lambda hosts: {h: (1e9 if h == "www.example.com" else None)
                                       for h in hosts})
    log = "\n".join([TLS_ERROR % (1764403200, "www.example.com", "www.example.com"),
                     TLS_ERROR % (1764403201, "blog.example.org", "blog.example.org"),
                     TLS_OBTAINED % (1764403202, "blog.example.org")])
    views, problem = _states(paths, lambda: log)
    by_host = {v["host"]: v for v in views}
    assert problem is None
    assert by_host["example.com"]["state"] == ISSUED
    assert by_host["example.com"]["last_error"] is None
    www = by_host["www.example.com"]
    assert www["state"] == OBTAINING and www["lock_refreshed_at"] == "2001-09-09T01:46:40Z"
    assert www["last_error"]["ts"] == "2025-11-29T08:00:00Z"
    assert "urn:ietf:params:acme:error:connection" in www["last_error"]["message"]
    assert by_host["blog.example.org"]["state"] == NOT_ISSUED
    assert by_host["blog.example.org"]["last_error"] is None   # obtained since


def test_an_unreadable_log_or_lock_listing_never_hides_the_probe(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com"])
    probes(monkeypatch, {"example.com"})

    def down(*_a):
        raise DockerError("docker is not available here")
    monkeypatch.setattr(cert_state, "lock_refreshed", down)
    views, problem = _states(paths, down)
    assert views[0]["state"] == NOT_ISSUED and views[0]["probe"]["state"] == "missing"
    assert "docker is not available" in views[0]["problem"]
    assert problem.startswith("Caddy's log cannot be read")


def test_all_issued_reads_neither_locks_nor_log(paths, monkeypatch) -> None:
    live(paths, "shop", ["example.com"])

    def never(*_a):
        raise AssertionError("read although every host is issued")
    monkeypatch.setattr(cert_state, "lock_refreshed", never)
    views, problem = _states(paths, never)
    assert [v["state"] for v in views] == [ISSUED] and problem is None


def _no_docker(monkeypatch) -> None:
    monkeypatch.setattr(caddy_status, "_container", lambda: "running")
    monkeypatch.setattr("boxmunge.caddy_runtime_log.read_caddy_runtime_log",
                        lambda minutes: TLS_ERROR % (1764403200, "example.com", "example.com"))
    monkeypatch.setattr(cert_state, "lock_refreshed", lambda hosts: dict.fromkeys(hosts))


def test_caddy_status_json_and_exit_code(paths, monkeypatch, capsys) -> None:
    live(paths, "shop", ["example.com"])
    _no_docker(monkeypatch)
    assert caddy_status.run_caddy_status(paths, as_json=True) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["certificates"][0]["state"] == ISSUED
    assert report["sites"] == [{"site": "shop", "first_line": "example.com {"}]

    probes(monkeypatch, {"example.com"})
    assert caddy_status.run_caddy_status(paths) == 1
    out = capsys.readouterr().out
    assert "example.com (shop, production): MISSING" in out
    assert "last error 2025-11-29T08:00:00Z" in out
    assert "certs retry <project>" in out
    assert ".key" not in out


def test_local_ca_names_are_expected_not_failures(paths, monkeypatch, capsys) -> None:
    live(paths, "canary", ["canary.localhost"])
    probes(monkeypatch, {"canary.localhost"})
    _no_docker(monkeypatch)
    assert caddy_status.run_caddy_status(paths) == 0
    assert "canary.localhost (canary, production): local CA" in capsys.readouterr().out


def test_a_zerossl_certificate_is_flagged_as_not_renewable(paths, monkeypatch, capsys) -> None:
    from boxmunge import cert_probe
    from boxmunge.cert_probe import VALID, CertProbe
    live(paths, "shop", ["example.com"])
    _no_docker(monkeypatch)
    monkeypatch.setattr(cert_probe, "probe_host", lambda h: CertProbe(
        h, VALID, "trusted", "ZeroSSL ECC Domain Secure Site CA (ZeroSSL)",
        "2027-01-01T00:00:00Z", 30))
    caddy_status.run_caddy_status(paths)
    assert "NOTE: on a ZeroSSL certificate, which Caddy will not renew" in (
        capsys.readouterr().out)
