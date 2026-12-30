# SPDX-License-Identifier: Apache-2.0
"""0.13.8 installer fixes: the CrowdSec trim runs the venv being installed,
cscli explain's private temp dir is checked, and a hand-run --upgrade-shim
says so instead of dying with a bare 127."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"


def _exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def _trim_box(tmp_path: Path, *, new_venv: bool = True, new_has_module: bool = True) -> dict[str, str]:
    """env-a is live (the previous release: no crowdsec_acquis); env-b is the standby."""
    root = tmp_path / "root"
    root.mkdir()
    log = tmp_path / "old-python-calls"
    _exe(root / "env-a" / "bin" / "python",
         f'echo "$@" >> {log}\necho "No module named boxmunge.crowdsec_acquis" >&2\nexit 1\n')
    if new_venv:
        body = (f'shift\nPYTHONPATH={REPO / "src"} exec {sys.executable} "$@"\n' if new_has_module
                else 'echo "No module named boxmunge.crowdsec_acquis" >&2\nexit 1\n')
        _exe(root / "env-b" / "bin" / "python", body)
    (root / "env-active").symlink_to(root / "env-a")
    listing = json.dumps({"collections": [{"name": "crowdsecurity/caddy", "status": "enabled",
                                           "version": "0.1", "collections": []}]})
    cscli = _exe(tmp_path / "cscli", f"echo cscli >> {tmp_path}/cscli-calls\necho '{listing}'\n")
    return {"BOXMUNGE_ROOT": str(root), "BOXMUNGE_CSCLI": str(cscli),
            "BOXMUNGE_ACQUIS_FILE": str(tmp_path / "acquis.yaml"), "BOXMUNGE_ACQUIS_DIR": str(tmp_path / "acquis.d")}


def _trim(env: dict[str, str], shim: bool) -> subprocess.CompletedProcess:
    full = {k: v for k, v in os.environ.items() if not k.startswith("BOXMUNGE_")}
    return subprocess.run(["bash", str(BOOTSTRAP / "crowdsec-trim.sh")], capture_output=True, text=True,
                          env={**full, **env, "FROM_UPGRADE_SHIM": "1" if shim else "0"}, check=False)


def test_trim_in_an_upgrade_uses_the_standby_venv_not_the_previous_releases(tmp_path: Path) -> None:
    env = _trim_box(tmp_path)
    result = _trim(env, shim=True)
    assert result.returncode == 0, result.stderr
    assert "Caddy's CrowdSec rules are not installed" not in result.stdout
    assert not (tmp_path / "old-python-calls").exists()


def test_trim_by_hand_uses_env_active(tmp_path: Path) -> None:
    env = _trim_box(tmp_path)
    result = _trim(env, shim=False)
    assert result.returncode == 1
    assert "boxmunge.crowdsec_acquis" in result.stderr
    assert (tmp_path / "old-python-calls").exists()


def test_trim_with_no_standby_venv_fails_naming_python_not_the_hub(tmp_path: Path) -> None:
    result = _trim(_trim_box(tmp_path, new_venv=False), shim=True)
    assert result.returncode == 1
    assert "env-b/bin/python is missing or cannot import boxmunge.crowdsec_acquis" in result.stderr
    assert "hub" in result.stderr and "not the CrowdSec hub" in result.stderr
    assert not (tmp_path / "old-python-calls").exists()


def test_trim_with_a_venv_lacking_the_module_fails_naming_python_not_the_hub(tmp_path: Path) -> None:
    result = _trim(_trim_box(tmp_path, new_has_module=False), shim=True)
    assert result.returncode == 1
    assert "not the CrowdSec hub" in result.stderr
    assert "It said: No module named boxmunge.crowdsec_acquis" in result.stderr
    assert not (tmp_path / "cscli-calls").exists()


def test_trim_says_why_cscli_could_not_list(tmp_path: Path) -> None:
    env = _trim_box(tmp_path)
    _exe(tmp_path / "cscli", 'echo "level=info msg=loading" >&2\necho "x509: certificate has expired" >&2\nexit 1\n')
    result = _trim(env, shim=True)
    assert result.returncode == 1
    assert result.stderr.strip().endswith("will retry next upgrade. It said: x509: certificate has expired")


def test_explain_with_no_private_temp_dir_fails_and_does_not_run_cscli(tmp_path: Path) -> None:
    src = (BOOTSTRAP / "crowdsec-acquis.sh").read_text()
    start = src.index("explain_takes() {")
    func = src[start:src.index("\n}\n", start) + 3]
    _exe(tmp_path / "bin" / "cscli", f"echo ran >> {tmp_path}/ran\n")
    script = f'{func}\nexplain_takes syslog line x || echo "rc=$?"\n'
    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, check=False,
        env={"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "TMPDIR": str(tmp_path / "missing")})
    assert "cscli explain: no private temp dir" in result.stdout
    assert "rc=1" in result.stdout
    assert not (tmp_path / "ran").exists()


def _guard(tmp_path: Path, live: str | None, shim: bool, standby_python: bool) -> subprocess.CompletedProcess:
    """Run install.sh's release_venv + --upgrade-shim guard against a throwaway root."""
    src = (REPO / "install.sh").read_text()
    start = src.index('LOCK_VENV="$(release_venv')
    guard = src[start:src.index('"${LOCK_VENV}/bin/python" -P', start)]
    root = tmp_path / "root"
    root.mkdir()
    if live:
        (root / "env-active").symlink_to(root / live)
    if standby_python:
        _exe(root / "env-b" / "bin" / "python", "exit 0\n")
    script = (f'set -euo pipefail\nsource {BOOTSTRAP / "release-venv.sh"}\nBOXMUNGE_ROOT={root}\n'
              f'FROM_UPGRADE_SHIM={1 if shim else 0}\n{guard}\necho reached\n')
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)


def test_upgrade_shim_by_hand_says_so(tmp_path: Path) -> None:
    result = _guard(tmp_path, "env-a", shim=True, standby_python=False)
    assert result.returncode == 1
    assert "--upgrade-shim is the upgrade shim's own call; run sudo bash install.sh instead" in result.stderr
    assert "reached" not in result.stdout


def test_upgrade_shim_during_an_upgrade_is_not_stopped(tmp_path: Path) -> None:
    result = _guard(tmp_path, "env-a", shim=True, standby_python=True)
    assert result.returncode == 0, result.stderr
    assert "reached" in result.stdout


def test_a_plain_install_is_not_stopped_by_the_guard(tmp_path: Path) -> None:
    result = _guard(tmp_path, "env-a", shim=False, standby_python=False)
    assert result.returncode == 0, result.stderr
