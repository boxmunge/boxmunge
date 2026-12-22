# SPDX-License-Identifier: Apache-2.0
"""Pin what the gate and the per-plugin frontends load at start. Each is a
resident (if idle-exiting) Python process per box or per plugin, so modules
they never use are memory every box pays for. Before 0.13.7 both loaded the
whole action set: about 700 modules and ~48 MB peak RSS, against ~200 / ~22 MB
(frontend) and ~290 / ~28 MB (gate) now."""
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

ENTRIES = {
    # --installed-uid: apid's entry and the frontend it serves.
    "frontend": ("boxmunge.api.apid", "boxmunge.api.frontend", "boxmunge.api.idle_exit"),
    # --gate: apid's entry and what ui_runtime.build loads for the gate.
    "gate": ("boxmunge.api.apid", "boxmunge.api.ui_runtime", "boxmunge.api.ui_api",
             "boxmunge.api.idle_exit"),
}
CEILING = {"frontend": 230, "gate": 330}


def _loaded(modules):
    code = (f"import sys\nfor m in {list(modules)!r}: __import__(m)\n"
            "import json; print(json.dumps(sorted(sys.modules)))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True,
                         env={"PYTHONPATH": str(SRC), "PATH": "/usr/bin:/bin"})
    return json.loads(out.stdout)


@pytest.mark.parametrize("mode", sorted(ENTRIES))
def test_startup_imports_stay_small(mode):
    loaded = _loaded(ENTRIES[mode])
    heavy = [m for m in loaded if any(m == n or m.startswith(n + ".") for n in NEVER)]
    assert heavy == [], f"{mode} loads {heavy}; import them where they are used"
    assert len(loaded) <= CEILING[mode], (
        f"{mode} loads {len(loaded)} modules (ceiling {CEILING[mode]}); "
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
