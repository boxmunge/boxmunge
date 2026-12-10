# SPDX-License-Identifier: Apache-2.0
"""bootstrap/build-worker-user.sh: the boxmunge-build system account is made
once, as a system account with a group of its own, and an existing one that
cannot be used fails the step, naming the fix. getent, id and useradd are
faked over a passwd and a group file beside them."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "bootstrap" / "build-worker-user.sh"

FAKES = {
    "getent": r'''#!/bin/sh
d="$(dirname "$0")"
grep "^$2:" "$d/$1" || exit 2
''',
    "id": r'''#!/bin/sh
d="$(dirname "$0")"
line="$(grep "^$2:" "$d/passwd")" || { echo "id: '$2': no such user" >&2; exit 1; }
case "$1" in -u) echo "$line" | cut -d: -f3 ;; -g) echo "$line" | cut -d: -f4 ;; esac
''',
    "useradd": r'''#!/bin/sh
d="$(dirname "$0")"
echo "$@" >> "$d/useradd-calls"
name="$(eval echo \${$#})"
case " $* " in
  *" --user-group "*) echo "$name:x:996:" >> "$d/group"; gid=996 ;;
  *) gid="$(grep "^$name:" "$d/group" | cut -d: -f3)" ;;
esac
echo "$name:x:996:$gid::/nonexistent:/usr/sbin/nologin" >> "$d/passwd"
''',
}


def _run(tmp_path: Path, passwd: str = "", group: str = "") -> tuple[subprocess.CompletedProcess, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in FAKES.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "passwd").write_text("root:x:0:0::/root:/bin/sh\n" + passwd)
    (bin_dir / "group").write_text("root:x:0:\n" + group)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    return result, bin_dir


def test_a_box_without_the_account_gets_a_system_account_and_group(tmp_path) -> None:
    result, d = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    call = (d / "useradd-calls").read_text().split()
    assert {"--system", "--user-group", "--no-create-home"} <= set(call)
    assert call[call.index("--shell") + 1] == "/usr/sbin/nologin" and call[-1] == "boxmunge-build"
    assert "boxmunge-build:x:996:996:" in (d / "passwd").read_text()
    assert "Made the system account boxmunge-build" in result.stdout


def test_an_existing_group_is_given_its_user(tmp_path) -> None:
    result, d = _run(tmp_path, group="boxmunge-build:x:990:\n")
    assert result.returncode == 0, result.stderr
    call = (d / "useradd-calls").read_text().split()
    assert call[call.index("--gid") + 1] == "boxmunge-build" and "--user-group" not in call


def test_a_usable_account_is_left_alone(tmp_path) -> None:
    result, d = _run(tmp_path, "boxmunge-build:x:990:990::/nonexistent:/usr/sbin/nologin\n",
                     "boxmunge-build:x:990:\n")
    assert result.returncode == 0, result.stderr
    assert not (d / "useradd-calls").exists() and result.stdout == ""


@pytest.mark.parametrize("passwd, group, says", [
    ("boxmunge-build:x:990:990::/:/bin/sh\n", "", "without a group of that name"),
    ("boxmunge-build:x:990:100::/:/bin/sh\n", "boxmunge-build:x:990:\n", "usermod -g boxmunge-build"),
    ("boxmunge-build:x:0:990::/:/bin/sh\n", "boxmunge-build:x:990:\n", "from 1 to 65534"),
    ("boxmunge-build:x:70000:990::/:/bin/sh\n", "boxmunge-build:x:990:\n", "from 1 to 65534"),
])
def test_an_unusable_account_fails_the_step_naming_the_fix(tmp_path, passwd, group, says) -> None:
    result, d = _run(tmp_path, passwd, group)
    assert result.returncode == 1 and says in result.stderr, result.stderr
    assert not (d / "useradd-calls").exists()


def test_install_runs_it_and_notes_a_failure() -> None:
    text = (REPO / "install.sh").read_text()
    call = text.index('bash "${SCRIPT_DIR}/bootstrap/build-worker-user.sh"')
    assert "note_incomplete" in text[call:call + 300]
