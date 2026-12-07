# SPDX-License-Identifier: Apache-2.0
"""bootstrap/backup-signer.sh: the signer's root wrapper (what it runs, and
what of its caller's environment reaches Python), the key made by this
release's code, and install.sh's call. Plus the deploy units: none may take
away sudo, which the signer is reached through."""
from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "backup-signer.sh"
LIVE_PYTHON = "/opt/boxmunge/env-active/bin/python"


def _install(tmp_path: Path, ensure_rc: int = 0, shim: str = "0") -> subprocess.CompletedProcess:
    root = tmp_path / "root"
    (root / "bin").mkdir(parents=True, exist_ok=True)
    for slot in ("env-a", "env-b"):
        server = root / slot / "bin" / "boxmunge-server"
        server.parent.mkdir(parents=True, exist_ok=True)
        server.write_text(f'#!/bin/sh\necho "{slot} $*" >> "{tmp_path}/ensure.log"\n'
                          f"exit {ensure_rc}\n")
        server.chmod(0o755)
    if not (root / "env-active").is_symlink():
        (root / "env-active").symlink_to(root / "env-a")
    return subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], "BOXMUNGE_ROOT": str(root),
                               "FROM_UPGRADE_SHIM": shim})


def _wrapper(tmp_path: Path) -> Path:
    return tmp_path / "root" / "bin" / "boxmunge-backup-sign"


def test_the_wrapper_runs_the_entry_isolated_on_env_active(tmp_path) -> None:
    assert _install(tmp_path).returncode == 0
    wrapper = _wrapper(tmp_path)
    text = wrapper.read_text()
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    assert text.startswith("#!/bin/sh\n")
    for needed in ("cd / || exit 70", "exec /usr/bin/env -i ", "LC_ALL=C", "PYTHONSAFEPATH=1",
                   f"{LIVE_PYTHON} -I -m boxmunge.backup_sign_entry", "</dev/null"):
        assert needed in text, needed
    assert "active-slot" not in text and "upgrade-state" not in text
    assert not list((tmp_path / "root" / "bin").glob(".boxmunge-backup-sign.*"))


def test_the_wrapper_passes_on_sudo_uid_and_nothing_else(tmp_path) -> None:
    """Whatever deploy (or a root caller) has in its environment, Python gets
    PATH, LC_ALL, PYTHONSAFEPATH and SUDO_UID only, runs from / and reads
    nothing from stdin."""
    _install(tmp_path)
    fake = tmp_path / "python"
    fake.write_text('#!/bin/sh\npwd\necho "args=$*"\nenv | sort\ncat\n')
    fake.chmod(0o755)
    wrapper = tmp_path / "wrapper"
    wrapper.write_text(_wrapper(tmp_path).read_text().replace(LIVE_PYTHON, str(fake)))
    hostile = {"PATH": os.environ["PATH"], "SUDO_UID": "1000", "SUDO_USER": "supervisor",
               "PYTHONPATH": "/tmp/evil", "PYTHONSTARTUP": "/tmp/evil.py", "BASH_ENV": "/x",
               "LD_PRELOAD": "/tmp/evil.so", "HOME": "/tmp", "IFS": "x"}
    out = subprocess.run(["sh", str(wrapper), "sign", "myapp", "a b"], input="secret",
                         capture_output=True, text=True, env=hostile, cwd=tmp_path).stdout
    lines = out.splitlines()
    assert lines[:2] == ["/", "args=-I -m boxmunge.backup_sign_entry sign myapp a b"]
    env = dict(line.split("=", 1) for line in lines[2:] if "=" in line)
    env.pop("PWD", None)   # the shell running the fake sets it
    env.pop("SHLVL", None)
    env.pop("_", None)
    assert env == {"LC_ALL": "C", "PYTHONSAFEPATH": "1", "SUDO_UID": "1000",
                   "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    assert "secret" not in out
    hostile.pop("SUDO_UID")
    out = subprocess.run(["sh", str(wrapper), "check"], capture_output=True, text=True,
                         env=hostile).stdout
    assert "SUDO_UID" not in out


def test_the_key_is_ensured_by_this_releases_slot(tmp_path) -> None:
    assert _install(tmp_path, shim="1").returncode == 0
    assert (tmp_path / "ensure.log").read_text() == "env-b _backup-key-ensure\n"
    (tmp_path / "ensure.log").unlink()
    assert _install(tmp_path, shim="0").returncode == 0
    assert (tmp_path / "ensure.log").read_text() == "env-a _backup-key-ensure\n"


def test_a_failed_ensure_fails_the_script(tmp_path) -> None:
    assert _install(tmp_path, ensure_rc=1).returncode != 0


def test_install_sh_notes_a_signer_failure_before_the_units_start() -> None:
    """A hand-run install fails on it (note_incomplete); an upgrade only
    warns, so a signing problem never fails one."""
    text = (REPO / "install.sh").read_text()
    call = re.search(r'bash "\$\{SCRIPT_DIR\}/bootstrap/backup-signer\.sh" \\\n\s+\|\| '
                     r'note_incomplete ', text)
    assert call, "install.sh runs backup-signer.sh with || note_incomplete"
    assert call.start() < text.index("bootstrap/systemd-units.sh")
    assert call.start() > text.index("note_incomplete() {")


# Settings that set NoNewPrivileges, or imply it for a unit with User=
# (systemd.exec(5)): sudo then cannot raise privileges, so deploy's backups
# could not reach the signer.
NNP = ("NoNewPrivileges", "RestrictSUIDSGID", "SystemCallFilter", "SystemCallArchitectures",
       "RestrictAddressFamilies", "RestrictNamespaces", "PrivateDevices",
       "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectClock",
       "MemoryDenyWriteExecute", "RestrictRealtime", "LockPersonality", "DynamicUser",
       "CapabilityBoundingSet", "AmbientCapabilities", "SecureBits", "PrivateUsers")
DEPLOY_UNITS = sorted(p for p in (REPO / "systemd").glob("*.service")
                      if re.search(r"^User=deploy$", p.read_text(), re.M))


def test_the_deploy_units_that_back_up_are_the_ones_checked() -> None:
    assert {p.name for p in DEPLOY_UNITS} >= {"boxmunge-backup.service",
                                              "boxmunge-backup-sync.service",
                                              "boxmunge-jobs.service"}


@pytest.mark.parametrize("unit", DEPLOY_UNITS, ids=lambda p: p.name)
def test_no_deploy_unit_takes_away_sudo(unit) -> None:
    set_here = {line.split("=", 1)[0].strip() for line in unit.read_text().splitlines()
                if "=" in line and not line.lstrip().startswith("#")}
    assert not set_here & set(NNP), f"{unit.name} sets {sorted(set_here & set(NNP))}"
