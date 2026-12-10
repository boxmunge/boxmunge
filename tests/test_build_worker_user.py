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
    "usermod": r'''#!/bin/sh
echo "$@" >> "$(dirname "$0")/usermod-calls"
''',
    "install": r'''#!/bin/sh
echo "$@" >> "$(dirname "$0")/install-calls"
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


CHECK = r'''#!/bin/sh
d="$(dirname "$0")"
echo "$@" >> "$d/check-args"
if [ "$4" = --block-to-reserve ]; then cat "$d/block" 2>/dev/null; exit 0; fi
[ -f "$d/problem" ] && { cat "$d/problem" >&2; exit 1; }
exit 0
'''


def _run(tmp_path: Path, passwd: str = "", group: str = "", *, problem: str | None = None,
         from_shim: str = "0", block: str = "1048576") -> tuple[subprocess.CompletedProcess, Path]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in FAKES.items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    (bin_dir / "passwd").write_text("root:x:0:0::/root:/bin/sh\n" + passwd)
    (bin_dir / "group").write_text("root:x:0:\n" + group)
    root = tmp_path / "root"
    for slot in ("env-a", "env-b"):
        (root / slot / "bin").mkdir(parents=True)
        (root / slot / "bin" / "python").write_text(CHECK)
        (root / slot / "bin" / "python").chmod(0o755)
    (root / "env-active").symlink_to(root / "env-a")
    for slot in ("env-a", "env-b"):
        if problem:
            (root / slot / "bin" / "problem").write_text(problem)
        if block:
            (root / slot / "bin" / "block").write_text(block + "\n")
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "BOXMUNGE_ROOT": str(root),
           "FROM_UPGRADE_SHIM": from_shim}
    result = subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True)
    return result, bin_dir


@pytest.mark.parametrize("from_shim, slot", [("0", "env-active"), ("1", "env-b")])
def test_a_box_without_the_account_gets_a_system_account_and_group(tmp_path, from_shim, slot) -> None:
    result, d = _run(tmp_path, from_shim=from_shim)
    assert result.returncode == 0, result.stderr
    call = (d / "useradd-calls").read_text().split()
    assert {"--system", "--user-group", "--no-create-home"} <= set(call)
    assert call[call.index("--shell") + 1] == "/usr/sbin/nologin" and call[-1] == "boxmunge-build"
    assert "boxmunge-build:x:996:996:" in (d / "passwd").read_text()
    assert "Made the system account boxmunge-build" in result.stdout
    # This release's own check judges the account (under the shim, its standby slot).
    real = {"env-active": "env-a"}.get(slot, slot)
    assert (tmp_path / "root" / real / "bin" / "check-args").read_text().splitlines() == [
        "-I -m boxmunge.build_account --block-to-reserve", "-I -m boxmunge.build_account"]
    # The block this release's code chose is reserved for the account, in both files.
    assert (d / "usermod-calls").read_text().split() == [
        "--add-subuids", "1048576-1114111", "--add-subgids", "1048576-1114111", "boxmunge-build"]
    assert "Reserved ids 1048576-1114111" in result.stdout


def test_an_existing_group_is_given_its_user(tmp_path) -> None:
    result, d = _run(tmp_path, group="boxmunge-build:x:990:\n")
    assert result.returncode == 0, result.stderr
    call = (d / "useradd-calls").read_text().split()
    assert call[call.index("--gid") + 1] == "boxmunge-build" and "--user-group" not in call


def test_an_existing_account_with_its_block_is_never_changed(tmp_path) -> None:
    result, d = _run(tmp_path, "boxmunge-build:x:990:990::/nonexistent:/usr/sbin/nologin\n",
                     "boxmunge-build:x:990:\n", block="")
    assert result.returncode == 0, result.stderr
    assert not (d / "useradd-calls").exists() and not (d / "usermod-calls").exists()
    assert result.stdout == ""


def test_an_unusable_account_fails_the_step_naming_the_fix(tmp_path) -> None:
    result, d = _run(tmp_path, "boxmunge-build:x:990:990::/home/b:/bin/bash\n",
                     "boxmunge-build:x:990:\n",
                     problem="ERROR: the build workers' account boxmunge-build has login shell /bin/bash",
                     block="")
    assert result.returncode == 1 and "login shell /bin/bash" in result.stderr
    assert not (d / "useradd-calls").exists()


def test_install_runs_it_and_notes_a_failure() -> None:
    text = (REPO / "install.sh").read_text()
    call = text.index('bash "${SCRIPT_DIR}/bootstrap/build-worker-user.sh"')
    assert 'FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}"' in text[call - 120:call]
    assert "note_incomplete" in text[call:call + 300]
