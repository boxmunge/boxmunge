"""Memory and IO tuning install.sh applies on every install and upgrade:
THP on madvise, the AIDE daily check's priority. Run in bash on temp paths."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BOOTSTRAP = REPO / "bootstrap"
INSTALL = (REPO / "install.sh").read_text()


def _run(script: str, **env: str) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(BOOTSTRAP / script)], capture_output=True, text=True,
                          timeout=30, check=False, env={**os.environ, **env})


def test_thp_is_set_now_and_at_boot(tmp_path) -> None:
    thp, tmpfiles = tmp_path / "enabled", tmp_path / "d" / "boxmunge-thp.conf"
    thp.write_text("always [madvise] never\n")
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(thp), BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0, result.stderr
    assert thp.read_text() == "madvise\n"
    assert "w /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n" in tmpfiles.read_text()


def test_thp_is_skipped_quietly_where_the_file_is_missing(tmp_path) -> None:
    tmpfiles = tmp_path / "boxmunge-thp.conf"
    result = _run("thp.sh", BOXMUNGE_THP_FILE=str(tmp_path / "absent"),
                  BOXMUNGE_THP_TMPFILES=str(tmpfiles))
    assert result.returncode == 0 and "left as it is" in result.stdout
    assert not tmpfiles.exists()


def test_install_runs_thp_on_every_install_and_upgrade() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/thp.sh"' in INSTALL
