# SPDX-License-Identifier: Apache-2.0
"""Pin what the gate and the per-plugin frontends load at start. Each is a
resident (if idle-exiting) Python process per box or per plugin, so modules
they never use are memory every box pays for. Before 0.13.7 both loaded the
whole action set: about 700 modules (440 of them boxmunge's) and ~48 MB peak
RSS, against ~200 / ~22 MB (frontend) and ~290 / ~28 MB (gate) now."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src"

# Loaded only by the worker (or on a request that needs them).
NEVER = ("boxmunge.api.actions", "boxmunge.api.invoke", "boxmunge.api.host",
         "boxmunge.api.live_state", "boxmunge.host_metrics", "boxmunge.traffic_shield",
         "boxmunge.notify", "boxmunge.alert_channels", "boxmunge.commands",
         "boxmunge.api.dev", "boxmunge.cve", "boxmunge.snapshot_trust")

# What each process has loaded once it is ready to serve: apid's entry, then
# the app its mode builds. The gate is built for real (ui_runtime.build) on
# a scratch box; only root's ownership checks and key files are stood in for.
STARTS = {
    "frontend": """
import boxmunge.api.apid, boxmunge.api.idle_exit
from boxmunge.api.frontend import Frontend
Frontend()
""",
    "gate": """
import os
from pathlib import Path
import boxmunge.api.apid, boxmunge.api.idle_exit
from boxmunge.api import root_state, ui_runtime
from boxmunge.paths import BoxPaths
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
root_state.OWNER, root_state.GROUP = os.getuid(), os.getgid()
paths = BoxPaths(Path(os.environ["BM_ROOT"]))
paths.config.mkdir(mode=0o755)
ui_runtime.read = lambda paths: {"version": 1, "auth_host": "auth.example.com"}
ui_runtime.key_bytes = lambda path, **kw: b"k" * 32
ui_runtime.private_key = lambda paths: Ed25519PrivateKey.generate()
assert type(ui_runtime.build(paths)).__name__ == "GateApiApp"
""",
}
# boxmunge modules only, so a Python release that reshuffles the stdlib
# cannot trip it. Before 0.13.7 both loaded about 440.
CEILING = {"frontend": 40, "gate": 75}


def _loaded(start, root):
    code = start + "\nimport json, sys; print(json.dumps(sorted(sys.modules)))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin", "BM_ROOT": str(root)})
    return json.loads(out.stdout.splitlines()[-1])


@pytest.mark.parametrize("mode", sorted(STARTS))
def test_startup_imports_stay_small(mode, tmp_path):
    loaded = [m for m in _loaded(STARTS[mode], tmp_path) if m == "boxmunge" or m.startswith("boxmunge.")]
    heavy = [m for m in loaded if any(m == n or m.startswith(n + ".") for n in NEVER)]
    assert heavy == [], f"{mode} loads {heavy}; import them where they are used"
    assert len(loaded) <= CEILING[mode], (
        f"{mode} loads {len(loaded)} boxmunge modules (ceiling {CEILING[mode]}); "
        "check what grew before raising the ceiling")


def test_the_gate_registry_loads_on_the_first_approval_only():
    code = ("import sys\nfrom boxmunge.api.ui_runtime import _ActionsOnDemand\n"
            "r = _ActionsOnDemand()\nassert 'boxmunge.api.actions' not in sys.modules\n"
            "a = r.get('project.pause')\nassert a.name == 'project.pause' and r.get('project.pause') is a\n"
            "from boxmunge.api.result import ActionError\n"
            "try:\n    r.get('no.such')\nexcept ActionError as e:\n    print(e.code.value)\n")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"})
    assert out.stdout.strip() == "not_found"
