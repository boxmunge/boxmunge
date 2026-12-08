# SPDX-License-Identifier: Apache-2.0
"""bootstrap/auditd.sh: its rules load only once every watched path exists
(init-host.sh creates /opt/boxmunge first), and a failure to start says what
failed instead of guessing."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
AUDITD = (REPO / "bootstrap" / "auditd.sh").read_text()
INIT_HOST = (REPO / "bootstrap" / "init-host.sh").read_text()
SOURCE_LINE = 'source "$(dirname "$0")/auditd.sh"'


def _watched() -> list[str]:
    rules = AUDITD.split("<<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]
    return re.findall(r"^-w (\S+)", rules, re.M)


# An `install -d` command, with its continuation lines, at the start of a line.
_INSTALL_D = re.compile(r"^install -d (?:[^\n]*\\\n)*[^\n]*", re.M)


def _made_before_auditd(script: str, watched: str) -> bool:
    """Whether an `install -d` command (not a comment) creates `watched`
    before auditd.sh is sourced."""
    at = script.index(SOURCE_LINE)
    made = '"${BOXMUNGE_ROOT}/' + watched.removeprefix("/opt/boxmunge/").rstrip("/") + '"'
    return any(made in m.group(0) for m in _INSTALL_D.finditer(script) if m.start() < at)


def test_init_host_creates_every_watched_boxmunge_dir_before_the_rules_load() -> None:
    """The rehearsal: auditd.sh ran before /opt/boxmunge/bin existed, so
    auditctl refused the watch and auditd never started."""
    assert INIT_HOST.count(SOURCE_LINE) == 1
    ours = [w for w in _watched() if w.startswith("/opt/boxmunge/")]
    assert ours, "auditd.sh watches no /opt/boxmunge path"
    for watched in ours:
        assert _made_before_auditd(INIT_HOST, watched), f"{watched} is not created before auditd.sh"


def test_a_comment_naming_the_dirs_does_not_count_as_creating_them() -> None:
    script = ('# install -d "${BOXMUNGE_ROOT}/bin" "${BOXMUNGE_ROOT}/config"\n'
              f"{SOURCE_LINE}\n"
              'install -d -m 755 -o root -g root \\\n    "${BOXMUNGE_ROOT}/bin"\n')
    assert not _made_before_auditd(script, "/opt/boxmunge/bin/")
    moved = script.split(SOURCE_LINE + "\n")
    assert _made_before_auditd(moved[0] + moved[1] + SOURCE_LINE + "\n", "/opt/boxmunge/bin/")


def test_every_watched_path_is_checked_before_loading() -> None:
    assert AUDITD.index("missing+=") < AUDITD.index("load_output=\"$(augenrules --load")
    assert "install -d -m 700 -o root -g root /root/.ssh" in AUDITD


def test_no_guess_about_the_kernel_or_the_environment() -> None:
    assert "expected in some" not in AUDITD
    assert "2>/dev/null || true" not in AUDITD.split("systemctl enable auditd", 1)[1]


def _function(name: str) -> str:
    found = re.search(rf"^{name}\(\) {{\n.*?^}}\n", AUDITD, re.M | re.S)
    assert found, name
    return found.group(0)


def _failed(tmp_path: Path, *, kernel_rc: int) -> subprocess.CompletedProcess:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in {
        "systemctl": 'echo "status of $*"; echo "line 14: Error sending add rule data request"',
        "auditctl": f'echo "auditctl says $*"; exit {kernel_rc}',
    }.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    script = ("audit_units=(audit-rules auditd)\n" + _function("auditd_failed")
              + 'auditd_failed\necho "carried on"\n')
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                          timeout=30, check=False, env=env)


def test_a_unit_failure_stops_the_install_and_shows_the_units(tmp_path) -> None:
    result = _failed(tmp_path, kernel_rc=0)
    assert result.returncode == 1 and "carried on" not in result.stdout
    assert "status of --no-pager --lines=15 status audit-rules" in result.stderr
    assert "line 14: Error sending add rule data request" in result.stderr
    assert "systemctl restart audit-rules auditd" in result.stderr
    assert "not usable" not in result.stderr


def test_kernel_without_audit_is_reported_from_auditctl(tmp_path) -> None:
    result = _failed(tmp_path, kernel_rc=1)
    assert result.returncode == 0 and "carried on" in result.stdout
    assert ("the kernel's audit subsystem is not usable here (auditctl -s: auditctl says -s)"
            in result.stderr)
