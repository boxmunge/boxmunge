"""The published 0.12.8 gate accepts the target's floor refusal before migration."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from boxmunge import readiness
from boxmunge.readiness_contract import to_json
from boxmunge.upgrade_floor import BRIDGE_COMMAND
from tests.readiness_helpers import make_box

LEGACY_SHIM = (Path(__file__).parent / "integration" / "old_shims" /
               "boxmunge-upgrade-v0.12.8")


def _library(name: str) -> str:
    text = LEGACY_SHIM.read_text()
    return text.split(
        f"# >>> inlined from boxmunge-upgrade.d/{name}.sh by scripts/build-shim.py\n", 1
    )[1].split(f"# <<< boxmunge-upgrade.d/{name}.sh", 1)[0]


@pytest.mark.parametrize("target", ["0.13.0", "0.13.0-rc.1"])
@pytest.mark.parametrize("installed", ["0.12.8", "0.12.9", "0.12.9+abc1234"])
def test_0128_gate_refuses_the_real_floor_answer_before_migration(tmp_path, monkeypatch, target, installed):
    paths = make_box(tmp_path / "bm", installed=installed)
    paths.version_file.write_text(installed + "\n")
    monkeypatch.setattr(readiness, "get_build_version", lambda: target)
    answer = readiness.evaluate(paths)
    (tmp_path / "answer.json").write_text(json.dumps(to_json(answer)))
    # Run the published gate and its JSON reader, with only host operations
    # replaced. Its readiness input is this target's real floor finding.
    script = _library("readiness") + _library("gate") + r'''
TMP_DOWNLOAD="$TEST_DIR"
GATE=1
log() { printf '%s\n' "$*"; }
standby_slot() { echo b; }
remove_slot() { echo "remove_slot $1" >> "$TEST_DIR/calls"; }
bm_log() { :; }
send_notification() { :; }
die() { printf '%s\n' "$*"; exit 1; }
run_readiness() { cp "$TEST_DIR/answer.json" "$2"; return 1; }
preflight_fail() { echo blocklist >> "$TEST_DIR/calls"; exit 1; }
gate_readiness "$TEST_TARGET" b
echo userns_upgrade_step >> "$TEST_DIR/calls"
'''
    result = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, check=False, timeout=20,
        env={**os.environ, "TEST_DIR": str(tmp_path), "TEST_TARGET": target},
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"Not upgrading to {target}: its readiness check found what blocks it" in result.stdout
    assert BRIDGE_COMMAND in result.stdout
    assert f"{target} is not blocklisted" in result.stdout
    assert (tmp_path / "calls").read_text() == "remove_slot b\n"
