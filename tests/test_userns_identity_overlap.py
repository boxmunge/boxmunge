# SPDX-License-Identifier: Apache-2.0
"""The journalled range is refused when another owner took it in between."""
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.userns import offset as uo
from boxmunge.userns import switch

S = 1114112
BOOT = Path(__file__).resolve().parents[1] / "bootstrap" / "userns.sh"


@pytest.fixture
def etc(tmp_path, monkeypatch):
    monkeypatch.setattr(uo, "ETC", tmp_path)
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(switch.subprocess, "run", run)
    monkeypatch.setattr(switch.grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=999))
    monkeypatch.setattr(switch.pwd, "getpwnam", lambda name: SimpleNamespace(pw_uid=999))
    return tmp_path, calls


@pytest.mark.parametrize("taken", ["boxmunge-build:1114112:65536", "someone:1100000:20000",
                                   "1234:1179647:1"])
def test_an_overlapping_line_of_any_owner_refuses_before_usermod(etc, taken):
    tmp, calls = etc
    (tmp / "subuid").write_text(f"deploy:100000:65536\n{taken}\n")
    (tmp / "subgid").write_text("deploy:100000:65536\n")
    with pytest.raises(switch.MigrationError, match="overlaps another owner"):
        switch.create_identity(S)
    assert not [c for c in calls if c[0] == "usermod"]


def test_adjacent_lines_do_not_count(etc):
    tmp, calls = etc
    (tmp / "subuid").write_text("boxmunge-build:1048576:65536\nx:1179648:65536\n")
    (tmp / "subgid").write_text("boxmunge-build:1048576:65536\n")
    with pytest.raises(switch.MigrationError, match="not 1114112-1179647"):
        switch.create_identity(S)  # usermod is stubbed, so the files stay without our line
    assert [c for c in calls if c[0] == "usermod"]


def _bash_overlap(entries: str, s: int) -> str:
    script = f'source "{BOOT}"; _userns_foreign_overlap "$1" "$2"'
    return subprocess.run(["bash", "-c", script, "-", entries, str(s)],
                          capture_output=True, text=True, check=True).stdout


def test_bootstrap_reports_foreign_overlaps_and_ignores_adjacent_lines():
    assert "boxmunge-build:1114112:65536" in _bash_overlap("boxmunge-build:1114112:65536", S)
    assert "x:1100000:20000" in _bash_overlap("x:1100000:20000", S)
    assert _bash_overlap("boxmunge-build:1048576:65536\nx:1179648:65536", S) == ""
    assert _bash_overlap(f"{uo.REMAP_NAME}:{S}:65536", S) == ""


def test_bootstrap_checks_overlap_before_usermod():
    body = BOOT.read_text().split("userns_identity() {", 1)[1].split("\n}", 1)[0]
    assert body.index("_userns_foreign_overlap") < body.index("usermod")
