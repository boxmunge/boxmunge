# SPDX-License-Identifier: Apache-2.0
"""The gate harness (scripts/gate) is a developer tool: the staged bundle must not carry it."""
from __future__ import annotations

from pathlib import Path

MAKEFILE = Path(__file__).resolve().parents[1] / "Makefile"


def test_the_bundle_recipe_removes_scripts_gate_after_copying_scripts() -> None:
    recipe = [line.strip() for line in MAKEFILE.read_text().splitlines() if line.startswith("\t")]
    copied = next(i for i, line in enumerate(recipe) if line.startswith("cp -r $(BUNDLE_DIRS)"))
    removed = [i for i, line in enumerate(recipe) if line == "rm -rf $(STAGE)/boxmunge/scripts/gate"]
    assert removed and removed[0] > copied, "the bundle recipe must delete the staged scripts/gate after copying scripts/"
    assert "scripts" in bundle_dirs(), "scripts/ is bundled, so scripts/gate must be removed from it"
    assert recipe.index("rm -rf $(STAGE)/boxmunge/scripts/gate") < next(
        i for i, line in enumerate(recipe) if line.startswith("python3 scripts/build-bundle.py")), "removal must precede packing"


def bundle_dirs() -> list[str]:
    line = next(l for l in MAKEFILE.read_text().splitlines() if l.startswith("BUNDLE_DIRS"))
    return line.split(":=")[1].split()
