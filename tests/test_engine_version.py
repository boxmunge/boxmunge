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
from boxmunge.engine_version import MIN_ENGINE_VERSION, UPGRADE_COMMAND, engine_version_problem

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


def _python_verdict(monkeypatch, out: str) -> tuple[str, str]:
    def fake_run(cmd, **kwargs):
        assert cmd == ["docker", "version", "--format", "{{.Server.Version}}"]
        return subprocess.CompletedProcess(cmd, 0, stdout=out.encode(), stderr=b"")
    with monkeypatch.context() as m:
        m.setattr(engine_version.subprocess, "run", fake_run)
        problem = engine_version_problem()
    if problem is None:
        return "ok", ""
    return ("old" if "is older than" in problem else
            "unreadable" if "could not read" in problem else "other"), problem


def _bash_verdict(tmp_path: Path, out: str, rc: int = 0) -> tuple[str, str]:
    fake = tmp_path / "bin" / "docker"
    fake.parent.mkdir(exist_ok=True)
    fake.write_text(f'#!/bin/sh\nprintf "%s" "$FAKE_ENGINE_OUT"\nexit {rc}\n')
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{fake.parent}:{os.environ['PATH']}", "FAKE_ENGINE_OUT": out}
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
