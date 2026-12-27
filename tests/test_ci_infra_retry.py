# SPDX-License-Identifier: Apache-2.0
"""scripts/ci-infra-retry.py: CI's Docker test jobs run once more only when
every failure is a known infrastructure failure, never for a test failure."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("ci_infra_retry", REPO / "scripts" / "ci-infra-retry.py")
retry = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(retry)

RATE_LIMIT = ("E   AssertionError: docker pull -q busybox:1.36: Error response from daemon: "
              "toomanyrequests: You have reached your unauthenticated pull rate limit")
PULL = ("E   subprocess.CalledProcessError: Command '['docker', 'pull', '-q', 'busybox:1.36']' "
        "returned non-zero exit status 1.")
TOKEN = ('E   ERROR: failed to authorize: failed to fetch anonymous token: Get "https://auth.docker'
         '.io/token?scope=repository": net/http: TLS handshake timeout')
AUTH_5XX = ("E   ERROR: registry probe of busybox:1.36 failed (exit 1): ERROR: failed to authorize: "
            "failed to fetch oauth token: unexpected status from POST request to "
            "https://auth.docker.io/token: 520")
MIRROR = "E   E: Failed to fetch http://deb.debian.org/debian/pool/x.deb  Connection failed [IP: 1]"
HUB = ("E         CrowdSec: the request to CrowdSec's servers failed: install the crowdsecurity/caddy collection: "
       "level=fatal msg=\"Error while installing 'crowdsecurity/caddy': while downloading crowdsecurity/caddy: "
       "while downloading crowdsecurity/base-http-scenarios: while downloading da…")
MISSING = "E   E: Failed to fetch http://deb.debian.org/debian/pool/x.deb  404  Not Found [IP: 1]"
ASSERT = "E   AssertionError: assert {} == {'myapp': '0.12.0'}"


def _junit(tmp_path: Path, *cases: tuple[str, str, str]) -> Path:
    body = "".join(
        f'<testcase classname="tests.t" name="{name}"><{kind} message="{name} failed">'
        f"    def test():\n        toomanyrequests = 1  # source, never scanned\n{text}\n"
        f"</{kind}></testcase>" for name, kind, text in cases)
    path = tmp_path / "junit.xml"
    path.write_text(f'<?xml version="1.0"?><testsuites><testsuite>{body}'
                    '<testcase classname="tests.t" name="ok"/></testsuite></testsuites>')
    return path


@pytest.mark.parametrize("text", [RATE_LIMIT, PULL, TOKEN, AUTH_5XX, MIRROR, HUB])
def test_only_infrastructure_failures_are_retried(tmp_path: Path, text: str) -> None:
    failed = retry.failed_tests(_junit(tmp_path, ("a", "error", text), ("b", "failure", text)))
    cause, lines = retry.decide(failed, "")
    assert cause
    assert all("infrastructure" in ln for ln in lines)


@pytest.mark.parametrize("text", [ASSERT, MISSING, ""])
def test_one_test_failure_among_them_is_never_retried(tmp_path: Path, text: str) -> None:
    failed = retry.failed_tests(_junit(tmp_path, ("a", "error", RATE_LIMIT), ("b", "failure", text)))
    cause, lines = retry.decide(failed, RATE_LIMIT)
    assert cause is None
    assert any("`tests.t::b`: test failure" in ln for ln in lines)
    assert lines[-1] == "At least one test failed on its own: not retried."


def test_the_tests_source_lines_are_not_read(tmp_path: Path) -> None:
    """The signature in a test's own source (shown in its traceback) is no cause."""
    failed = retry.failed_tests(_junit(tmp_path, ("a", "failure", ASSERT)))
    assert retry.decide(failed, "")[0] is None


def test_a_report_with_no_failed_test_is_not_retried(tmp_path: Path) -> None:
    assert retry.decide(retry.failed_tests(_junit(tmp_path)), RATE_LIMIT)[0] is None


@pytest.mark.parametrize(("output", "retried"), [
    ("RuntimeError: BOXMUNGE_REQUIRE_INTEGRATION=1 but the Docker daemon is not reachable", True),
    ("ERROR: fetching https://dl-cdn.alpinelinux.org/alpine/v3.22/main: temporary error", True),
    ("ImportError while loading conftest", False),
    # The userns-dind daemon is one boxmunge restarts: no signature of its own.
    ("Cannot connect to the Docker daemon at unix:///var/run/docker.sock", False),
    # A test ran (progress, a section line): its failure blocks hold test source.
    (f"..F.  [ 50%]\n{RATE_LIMIT}", False),
    (f"=================================== FAILURES ===\n{RATE_LIMIT}", False),
    # dockerd's log, printed after a failure, may hold errors it survived.
    (f"ImportError\n--- last lines of /var/log/dockerd.log ---\n{RATE_LIMIT}", False),
    (f'ImportError\ntime="x" level=error msg="{RATE_LIMIT}"', False),
])
def test_without_a_report_only_output_before_any_test_decides(tmp_path: Path, output: str,
                                                              retried: bool) -> None:
    failed = retry.failed_tests(tmp_path / "absent.xml")
    assert failed == retry.MISSING
    assert bool(retry.decide(failed, output)[0]) is retried


def test_a_report_that_does_not_parse_is_never_retried(tmp_path: Path) -> None:
    junit = _junit(tmp_path, ("a", "error", RATE_LIMIT))
    junit.write_text(junit.read_text()[:150])  # cut short
    failed = retry.failed_tests(junit)
    assert failed == retry.UNPARSEABLE
    assert retry.decide(failed, RATE_LIMIT) == (
        None, ["The test report does not parse (cut short?): not retried."])


def test_the_runner_daemon_message_is_no_signature_in_a_report(tmp_path: Path) -> None:
    text = "E   docker: Cannot connect to the Docker daemon at unix:///var/run/docker.sock."
    assert retry.decide(retry.failed_tests(_junit(tmp_path, ("a", "error", text))), "")[0] is None


def _command(tmp_path: Path, *exits: tuple[int, str]) -> list[str]:
    """A command whose Nth run writes the Nth report text (if any) and exits."""
    script = tmp_path / "cmd.py"
    script.write_text(
        "import pathlib, sys\n"
        f"runs = pathlib.Path({str(tmp_path / 'runs')!r})\n"
        "n = int(runs.read_text()) if runs.exists() else 0\n"
        "runs.write_text(str(n + 1))\n"
        f"rc, report = {list(exits)!r}[n]\n"
        f"if report: pathlib.Path({str(tmp_path / 'r' / 'junit.xml')!r}).write_text(report)\n"
        "sys.exit(rc)\n")
    return [sys.executable, str(script)]


def _report(tmp_path: Path, text: str) -> str:
    return _junit(tmp_path, ("a", "error", text)).read_text()


@pytest.fixture
def summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(retry, "ensure_docker", lambda: None)
    path = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(path))
    return path


def test_an_infrastructure_failure_runs_once_more_and_says_so(tmp_path: Path, summary: Path) -> None:
    cmd = _command(tmp_path, (1, _report(tmp_path, RATE_LIMIT)), (0, ""))
    assert retry.main([str(tmp_path / "r" / "junit.xml"), "--", *cmd]) == 0
    text = summary.read_text()
    assert "Retrying once: infrastructure failure (Docker Hub pull rate limit)" in text
    assert "Attempt 2 passed after the infrastructure retry." in text
    assert (tmp_path / "r" / "junit-attempt1.xml").exists()


def test_a_test_failure_runs_once(tmp_path: Path, summary: Path) -> None:
    cmd = _command(tmp_path, (1, _report(tmp_path, ASSERT)), (0, ""))
    assert retry.main([str(tmp_path / "r" / "junit.xml"), "--", *cmd]) == 1
    assert (tmp_path / "runs").read_text() == "1"
    assert "not retried" in summary.read_text()


def test_an_infrastructure_failure_is_retried_only_once(tmp_path: Path, summary: Path) -> None:
    report = _report(tmp_path, PULL)
    cmd = _command(tmp_path, (1, report), (1, report), (0, ""))
    assert retry.main([str(tmp_path / "r" / "junit.xml"), "--", *cmd]) == 1
    assert (tmp_path / "runs").read_text() == "2"
