# SPDX-License-Identifier: Apache-2.0
"""install.sh's install of the upgrade shim (bootstrap/install-shim.sh).

When the upgrade shim runs install.sh after its own self-update refused the
bundle's shim, bin/boxmunge-upgrade is the running shim. bash reads a script
from its file as it goes, so a `cp` over that inode would hand the running
upgrade the new bytes part-way through. The shim is gated on `bash -n` and
renamed into place instead."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = (REPO / "install.sh").read_text()
BASH = shutil.which("bash")


def _box(tmp: Path, bundle_shim: str) -> tuple[Path, Path]:
    """A bundle with <bundle_shim> and a box whose installed shim prints and
    sleeps; returns the bundle's install-shim.sh and the installed shim."""
    (tmp / "bundle" / "scripts").mkdir(parents=True)
    (tmp / "bundle" / "bootstrap").mkdir()
    (tmp / "bundle" / "scripts" / "boxmunge-upgrade").write_text(bundle_shim)
    shutil.copy(REPO / "bootstrap" / "install-shim.sh", tmp / "bundle" / "bootstrap")
    (tmp / "root" / "bin").mkdir(parents=True)
    dest = tmp / "root" / "bin" / "boxmunge-upgrade"
    dest.write_text('#!/usr/bin/env bash\necho "old: start"\nsleep 1\necho "old: end"\n')
    dest.chmod(0o755)
    return tmp / "bundle" / "bootstrap" / "install-shim.sh", dest


def _install(script: Path, tmp: Path) -> subprocess.CompletedProcess:
    return subprocess.run([BASH, str(script)], capture_output=True, text=True,
                          env={**os.environ, "BOXMUNGE_ROOT": str(tmp / "root")})


def test_the_running_shim_keeps_its_own_bytes(tmp_path: Path) -> None:
    script, dest = _box(tmp_path, '#!/usr/bin/env bash\necho "new: start"\nsleep 1\n'
                                  'echo "NEW BYTES IN THE RUNNING SHIM"\n')
    inode = dest.stat().st_ino
    running = subprocess.Popen([BASH, str(dest)], stdout=subprocess.PIPE, text=True)
    time.sleep(0.3)  # it has read up to its sleep
    proc = _install(script, tmp_path)
    out, _ = running.communicate(timeout=10)
    assert proc.returncode == 0, proc.stderr
    assert out == "old: start\nold: end\n"
    assert dest.stat().st_ino != inode
    assert "NEW BYTES" in dest.read_text()
    assert dest.stat().st_mode & 0o777 == 0o755
    assert [p.name for p in dest.parent.iterdir()] == ["boxmunge-upgrade"]


def test_a_shim_that_fails_bash_n_is_refused_and_the_old_one_kept(tmp_path: Path) -> None:
    script, dest = _box(tmp_path, "#!/usr/bin/env bash\nif then\n")
    before, inode = dest.read_bytes(), dest.stat().st_ino
    proc = _install(script, tmp_path)
    assert proc.returncode == 1
    assert "has syntax errors" in proc.stderr and "Install another release" in proc.stderr
    assert dest.read_bytes() == before and dest.stat().st_ino == inode
    assert os.listdir(dest.parent) == ["boxmunge-upgrade"]


def test_install_sh_installs_the_shim_only_through_install_shim() -> None:
    assert 'bash "${SCRIPT_DIR}/bootstrap/install-shim.sh"\n' in INSTALL_SH
    assert not re.search(r'^\s*cp [^\n]*scripts/boxmunge-upgrade"', INSTALL_SH, re.M)


# --- the version install.sh reports ----------------------------------------

def _version_block() -> str:
    """install.sh from INSTALLED_VERSION= to the end of the version record (the
    same span tests/integration/shim_hop.sh runs)."""
    m = re.search(r"^INSTALLED_VERSION=.*?^fi\n", INSTALL_SH, re.M | re.S)
    assert m, "the version block is not in install.sh"
    return m.group(0)


def _installed_version(tmp: Path, *, from_shim: int, bundle: str = "0.11.4",
                       live: str = "0.11.3") -> tuple[str, str]:
    """(INSTALLED_VERSION, config/version) with env-active on <live>, a bundle
    of <bundle> (both PEP 440, as pyproject.toml and pip say them), and
    config/version saying 0.11.2 to see whether it is written."""
    (tmp / "bundle" / "src" / "boxmunge").mkdir(parents=True)
    shutil.copy(REPO / "src" / "boxmunge" / "release_version.py",
                tmp / "bundle" / "src" / "boxmunge")
    (tmp / "bundle" / "pyproject.toml").write_text(
        f'[project]\nname = "boxmunge-server"\nversion = "{bundle}"\n')
    (tmp / "root" / "env-active" / "bin").mkdir(parents=True)
    (tmp / "root" / "config").mkdir()
    (tmp / "root" / "config" / "version").write_text("0.11.2\n")
    pip = tmp / "root" / "env-active" / "bin" / "pip"
    pip.write_text(f'#!/bin/sh\necho "Name: boxmunge-server"\necho "Version: {live}"\n')
    pip.chmod(0o755)
    script = tmp / "run.sh"
    script.write_text(f"set -euo pipefail\nSCRIPT_DIR={tmp / 'bundle'}\nBOXMUNGE_ROOT={tmp / 'root'}\n"
                      f"FROM_UPGRADE_SHIM={from_shim}\n" + _version_block() + 'echo "${INSTALLED_VERSION}"\n')
    proc = subprocess.run([BASH, str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip(), (tmp / "root" / "config" / "version").read_text().strip()


def test_run_by_the_shim_it_reports_the_bundle_version_not_the_live_one(tmp_path: Path) -> None:
    """The shim runs install.sh before its swap: env-active is still the
    previous release, so "boxmunge 0.11.3 installed successfully" was printed
    while 0.11.4 was being installed. The version record is the shim's."""
    assert _installed_version(tmp_path, from_shim=1) == ("0.11.4", "0.11.2")


def test_run_by_hand_it_reports_and_records_the_live_venv(tmp_path: Path) -> None:
    assert _installed_version(tmp_path, from_shim=0) == ("0.11.3", "0.11.3")


def test_a_release_candidate_is_reported_and_recorded_in_semver(tmp_path: Path) -> None:
    """pyproject.toml and pip say 0.12.0rc1; the shim refuses anything but
    semver in config/version, so install.sh records 0.12.0-rc.1."""
    (tmp_path / "shim").mkdir()
    (tmp_path / "hand").mkdir()
    assert _installed_version(tmp_path / "shim", from_shim=1, bundle="0.12.0rc1") == (
        "0.12.0-rc.1", "0.11.2")
    assert _installed_version(tmp_path / "hand", from_shim=0, live="0.12.0rc1") == (
        "0.12.0-rc.1", "0.12.0-rc.1")


@pytest.mark.parametrize("from_shim,bundle,live", [(0, "0.11.4", "0.12.0.dev1"),
                                                   (0, "0.11.4", ""),
                                                   (1, "0.12.0.dev1", "0.11.3")])
def test_a_version_that_is_no_release_stops_the_install(
        tmp_path: Path, from_shim: int, bundle: str, live: str) -> None:
    with pytest.raises(AssertionError, match="cannot tell which boxmunge release"):
        _installed_version(tmp_path, from_shim=from_shim, bundle=bundle, live=live)
    assert (tmp_path / "root" / "config" / "version").read_text() == "0.11.2\n"


def test_an_unbuilt_source_shim_is_refused_and_the_old_one_kept(tmp_path: Path) -> None:
    """The source shim passes `bash -n` but needs scripts/boxmunge-upgrade.d/
    beside it: installed into bin/ it would refuse every command."""
    script, dest = _box(tmp_path, "#!/usr/bin/env bash\n# >>> boxmunge-upgrade.d: loader\nexit 0\n")
    before, inode = dest.read_bytes(), dest.stat().st_ino
    proc = _install(script, tmp_path)
    assert proc.returncode == 1
    assert "unbuilt source shim" in proc.stderr and "Install another release" in proc.stderr
    assert dest.read_bytes() == before and dest.stat().st_ino == inode


def test_a_temp_left_by_a_killed_install_is_swept(tmp_path: Path) -> None:
    script, dest = _box(tmp_path, "#!/usr/bin/env bash\necho new\n")
    (dest.parent / ".boxmunge-upgrade.AbC123").write_text("half")
    assert _install(script, tmp_path).returncode == 0
    assert os.listdir(dest.parent) == ["boxmunge-upgrade"]


def test_a_failed_copy_leaves_no_temp(tmp_path: Path) -> None:
    script, dest = _box(tmp_path, "#!/usr/bin/env bash\necho new\n")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    (stubs / "chmod").write_text("#!/bin/sh\nexit 1\n")
    (stubs / "chmod").chmod(0o755)
    proc = subprocess.run([BASH, str(script)], capture_output=True, text=True,
                          env={**os.environ, "BOXMUNGE_ROOT": str(tmp_path / "root"),
                               "PATH": f"{stubs}:{os.environ['PATH']}"})
    assert proc.returncode != 0
    assert os.listdir(dest.parent) == ["boxmunge-upgrade"]
