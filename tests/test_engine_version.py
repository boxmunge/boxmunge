"""Docker Engine >= 28.0.0 is required: older engines ignore the gw_priority
that ranks a routed service's own networks above the shared proxy network.

install.sh (bootstrap/engine-version.sh) and engine_version.py each check
it; one table drives both, so the two parse every output the same way.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

from boxmunge import engine_version
from boxmunge.engine_version import (
    MIN_ENGINE_VERSION, REPO_INSTALL_COMMAND, UPGRADE_COMMAND, engine_version_problem,
)

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "install.sh"
SCRIPT = REPO / "bootstrap" / "engine-version.sh"

# (exact stdout of `docker version --format {{.Server.Version}}`, verdict)
CASES = [
    ("28.0.0\n", "ok"),
    ("28.5.2\n", "ok"),
    ("29.9.3\n", "ok"),
    ("30.0.0\n", "ok"),
    ("28.0.0-rc.1\n", "ok"),
    ("  29.1.0 \r\n", "ok"),
    ("27.5.1\n", "old"),
    ("26.1.5+dfsg1\n", "old"),        # Debian 13's own docker.io package
    ("20.10.24\n", "old"),
    ("", "unreadable"),
    ("28.0\n", "unreadable"),
    ("garbage\n", "unreadable"),
    ("28.0.0\nWARNING: x\n", "unreadable"),
]


def _python_verdict(monkeypatch, out: str, repo: bool = True) -> tuple[str, str]:
    def fake_run(cmd, **kwargs):
        if cmd[0] == "dpkg-query":
            assert cmd == ["dpkg-query", "-W", "-f=${db:Status-Status}", "docker-ce"]
            return subprocess.CompletedProcess(cmd, 0 if repo else 1,
                                               stdout="installed" if repo else "", stderr="")
        assert cmd == ["docker", "version", "--format", "{{.Server.Version}}"]
        return subprocess.CompletedProcess(cmd, 0, stdout=out.encode(), stderr=b"")
    with monkeypatch.context() as m:
        m.setattr(engine_version.subprocess, "run", fake_run)
        problem = engine_version_problem()
    if problem is None:
        return "ok", ""
    return ("old" if "is older than" in problem else
            "unreadable" if "could not read" in problem else "other"), problem


def _bash_verdict(tmp_path: Path, out: str, rc: int = 0, repo: bool = True) -> tuple[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "docker"
    fake.write_text(f'#!/bin/sh\nprintf "%s" "$FAKE_ENGINE_OUT"\nexit {rc}\n')
    dpkg = bin_dir / "dpkg-query"
    dpkg.write_text("#!/bin/sh\nprintf installed\n" if repo else
                    "#!/bin/sh\necho 'dpkg-query: no packages found matching docker-ce' >&2\n"
                    "exit 1\n")
    for f in (fake, dpkg):
        f.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_ENGINE_OUT": out}
    result = subprocess.run(["bash", "-c", f'bash "{SCRIPT}" && echo OK'],
                            capture_output=True, text=True, env=env)
    if result.returncode == 0 and result.stdout == "OK\n":
        return "ok", ""
    assert result.returncode == 1 and "OK" not in result.stdout, result
    err = result.stderr
    return ("old" if "is older than" in err else
            "unreadable" if "could not read" in err else "other"), err


@pytest.mark.parametrize("out,verdict", CASES)
def test_python_and_install_sh_agree_on_the_engine_version(
        tmp_path: Path, monkeypatch, out: str, verdict: str) -> None:
    py, py_msg = _python_verdict(monkeypatch, out)
    sh, sh_msg = _bash_verdict(tmp_path, out)
    assert (py, sh) == (verdict, verdict), (py_msg, sh_msg)
    if verdict == "old":
        for msg in (py_msg, sh_msg):
            assert UPGRADE_COMMAND in msg and "restarts the Docker daemon" in msg


@pytest.mark.parametrize("repo", [True, False], ids=["from Docker's repo", "from elsewhere"])
def test_the_advice_fits_where_docker_came_from_and_both_say_it_alike(
        tmp_path: Path, monkeypatch, repo: bool) -> None:
    """A Docker not from Docker's repository (Debian's docker.io 26.1.5) has
    no docker-ce for --only-upgrade to upgrade: apt would skip it and exit 0.
    Then the advice is to add the repository and install from it."""
    _, py_msg = _python_verdict(monkeypatch, "26.1.5+dfsg1\n", repo=repo)
    _, sh_msg = _bash_verdict(tmp_path, "26.1.5+dfsg1\n", repo=repo)
    assert sh_msg == f"ERROR: {py_msg}\n"
    assert (UPGRADE_COMMAND in py_msg) is repo
    assert (REPO_INSTALL_COMMAND in py_msg) is not repo
    assert "newer major" in py_msg and "security releases included" in py_msg


def test_an_unreachable_daemon_is_an_error_in_both(tmp_path: Path, monkeypatch) -> None:
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 1, stdout=b"", stderr=b"Cannot connect")
    with monkeypatch.context() as m:
        m.setattr(engine_version.subprocess, "run", fake_run)
        assert "Is the Docker daemon running?" in engine_version_problem()
    _, msg = _bash_verdict(tmp_path, "", rc=1)
    assert "is the Docker daemon running?" in msg


def test_install_sh_minimum_and_command_match_the_python_ones() -> None:
    text = SCRIPT.read_text()
    match = re.search(r'^MIN_ENGINE_VERSION="([0-9.]+)"$', text, re.M)
    assert match and match.group(1) == ".".join(map(str, MIN_ENGINE_VERSION))
    assert f'UPGRADE_COMMAND="{UPGRADE_COMMAND}"' in text


def test_install_sh_checks_the_engine_before_and_after_the_bootstrap() -> None:
    text = INSTALL_SH.read_text()
    assert text.count('bash "${SCRIPT_DIR}/bootstrap/engine-version.sh"') == 2
