#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run a CI test command; run it once more only when every failure is a
known infrastructure failure, never when any test failed on its own.

Infrastructure means the runner or a registry, not boxmunge: an image pull
refused or cut off (Docker Hub's rate limit, a registry timeout), the Docker
daemon unreachable before any test, a package mirror or CrowdSec hub download.
The decision
reads the JUnit report the command writes: every failed or errored test must
show one of those signatures in its error lines (the `E` lines and the
message, never the test's source). Without a report, the output decides only
when no test ever ran (no progress or section line of pytest's), and only
the lines before any dockerd log the dind entry point prints. A clean report
with a non-zero exit, a report it cannot parse, a run whose tests started but
wrote no report, or any one test failure: no retry.

"Cannot connect to the Docker daemon" is no signature: in the userns-dind
tier the daemon is one boxmunge itself reconfigures and restarts. The
conftest's own "the Docker daemon is not reachable" is: it is raised at
session start, before any test.

Each failed attempt, and why it was or was not retried, goes to the job
summary ($GITHUB_STEP_SUMMARY), so a job's failures are readable the moment
the job ends, and a retried infrastructure failure is reported as one (also
as a warning annotation on the run).

Before each attempt the runner's Docker daemon must answer `docker info`; if
it does not, it is restarted once (reported the same way).

Usage: ci-infra-retry.py JUNIT -- COMMAND...
"""
from __future__ import annotations

import collections
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

INFRA = {
    "Docker Hub pull rate limit": r"toomanyrequests",
    "registry unreachable": r"failed to fetch anonymous token|TLS handshake timeout"
                            r"|unexpected status from \w+ request to https://\S*docker\.io\S*: 5\d\d"
                            r"|(?:registry-1|auth|index)\.docker\.io\S*:? .*"
                            r"(?:i/o timeout|connection reset|connection refused|no such host)",
    "image pull failed": r"Command '\['docker', 'pull'|cannot pull \S+ \(named by ",
    "Docker daemon unreachable": r"the Docker daemon is not reachable",
    # Not a 404: a missing package is a real failure, not a mirror's hiccup.
    "package mirror download failed": r"Failed to fetch \S+\s+(?!\s|404)|Temporary failure resolving"
                                      r"|Hash Sum mismatch|dl-cdn\.alpinelinux\.org\S*: "
                                      r"(?:temporary error|network error|DNS)",
    # The step cuts cscli's message short, so its last cause (a 404, say) may not show.
    "CrowdSec hub download failed": r"Error while installing 'crowdsecurity/[^']+': while downloading ",
}
MISSING, UNPARSEABLE = "missing", "unparseable"  # failed_tests without a report
# pytest's own progress (`[ 42%]`) or section (`=== FAILURES ===`) lines: a test ran.
STARTED = re.compile(r"\[\s*\d+%\]|^=+ .+ =+$", re.M)
# run-in-dind.sh prints dockerd's log after a failure; its old errors decide nothing.
DOCKERD_LOG = re.compile(r"^--- last lines of /var/log/dockerd\.log ---$|level=", re.M)
ATTEMPTS = 2
LISTED = 30  # failed tests named in the summary, at most


def infra_cause(text: str) -> str | None:
    for cause, pattern in INFRA.items():
        if re.search(pattern, text):
            return cause
    return None


def failed_tests(junit: Path) -> list[tuple[str, str]] | str:
    """(test id, error lines) of each failed or errored test; MISSING without
    a report, UNPARSEABLE for one that does not parse (cut short, say)."""
    if not junit.exists():
        return MISSING
    try:
        root = ET.parse(junit).getroot()
    except (OSError, ET.ParseError):
        return UNPARSEABLE
    out = []
    for case in root.iter("testcase"):
        for bad in [*case.findall("failure"), *case.findall("error")]:
            test = "::".join(p for p in (case.get("classname"), case.get("name")) if p)
            errors = [ln for ln in (bad.text or "").splitlines() if ln.startswith("E ")]
            out.append((test, "\n".join([bad.get("message", ""), *errors])))
    return out


def before_any_test(output: str) -> str | None:
    """The output, when no test ever ran, up to any dockerd log; else None."""
    if STARTED.search(output):
        return None
    return DOCKERD_LOG.split(output, 1)[0]


def decide(failed: list[tuple[str, str]] | str, output: str) -> tuple[str | None, list[str]]:
    """The infrastructure cause(s) to retry for (None: do not retry), and the
    summary lines that explain the attempt."""
    if failed == UNPARSEABLE:
        return None, ["The test report does not parse (cut short?): not retried."]
    if failed == MISSING:
        early = before_any_test(output)
        if early is None:
            return None, ["Tests ran but wrote no report: not retried."]
        cause = infra_cause(early)
        why = f"infrastructure: {cause}" if cause else "not a known infrastructure failure"
        return cause, [f"No test ran and no report was written; {why}."]
    if not failed:
        return None, ["The command failed, but its report holds no failed test: not retried."]
    lines, causes = [], set()
    for test, text in failed:
        cause = infra_cause(text)
        causes.add(cause)
        shown = [ln for ln in text.strip().splitlines()
                 if cause is None or re.search(INFRA[cause], ln)] or [""]
        first = shown[0].removeprefix("E").strip()[:300]
        label = f"infrastructure ({cause})" if cause else "test failure"
        lines.append(f"- `{test}`: {label}: {first}")
    if len(lines) > LISTED:
        lines[LISTED:] = [f"- ... and {len(failed) - LISTED} more"]
    if None in causes:
        return None, [*lines, "", "At least one test failed on its own: not retried."]
    return ", ".join(sorted(causes)), lines


def summarise(text: str) -> None:
    print(text, flush=True)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(text + "\n\n")


def ensure_docker() -> None:
    """The Docker daemon answers, or is restarted once (and reported)."""
    def up() -> bool:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=60,
                              check=False).returncode == 0
    if up():
        return
    print("::warning title=Infrastructure::the runner's Docker daemon did not answer; "
          "restarting it", flush=True)
    subprocess.run(["sudo", "systemctl", "restart", "docker"], check=False)
    for _ in range(30):
        if up():
            summarise("**Infrastructure:** the runner's Docker daemon did not answer "
                      "and was restarted before the tests.")
            return
        time.sleep(2)
    summarise("**Infrastructure:** the runner's Docker daemon does not answer, "
              "even after a restart.")
    sys.exit(1)


def run(cmd: list[str]) -> tuple[int, str]:
    """Run cmd, passing its output through; its exit code and output tail."""
    tail: collections.deque[str] = collections.deque(maxlen=400)
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, errors="replace", env=env) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            tail.append(line)
    return proc.returncode, "".join(tail)


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        print(__doc__.rsplit("Usage: ", 1)[1], file=sys.stderr)
        return 2
    junit, cmd = Path(argv[0]), argv[2:]
    junit.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, ATTEMPTS + 1):
        ensure_docker()
        junit.unlink(missing_ok=True)
        rc, output = run(cmd)
        if rc == 0:
            if attempt > 1:
                summarise(f"Attempt {attempt} passed after the infrastructure retry.")
            return 0
        cause, lines = decide(failed_tests(junit), output)
        summarise("\n".join([f"### Attempt {attempt} of {ATTEMPTS} failed (exit {rc})", *lines]))
        if cause is None or attempt == ATTEMPTS:
            return rc
        if junit.exists():  # kept for the uploaded report
            junit.rename(junit.with_name(f"{junit.stem}-attempt{attempt}{junit.suffix}"))
        print(f"::warning title=Infrastructure retry::attempt {attempt} failed on "
              f"infrastructure ({cause}), not a test; running it once more", flush=True)
        summarise(f"**Retrying once: infrastructure failure ({cause}), not a test failure.**")
    raise AssertionError("unreachable: the last attempt returns")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
