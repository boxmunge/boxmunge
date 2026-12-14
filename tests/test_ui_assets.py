# SPDX-License-Identifier: Apache-2.0
"""Both first-party UIs ship current token CSS, local pinned fonts and drawings."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ui_assets", ROOT / "scripts/generate-ui-assets.py")
assets = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assets)


@pytest.mark.guard
def test_generated_first_party_ui_assets_are_current():
    result = subprocess.run([sys.executable, "scripts/generate-ui-assets.py", "--check"],
                            cwd=ROOT, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr


def test_all_theme_variants_are_complete_and_modes_do_not_duplicate_values():
    doc = json.loads((ROOT / assets.TOKENS).read_text())
    names = [name for group in doc["groups"].values() for name in group]
    assert len(names) == len(set(names)) == 82
    css = (ROOT / "gate/static/tokens.css").read_text()
    for theme, variants in doc["themes"].items():
        for mode in ("dark", "light"):
            assert set(variants[mode]) == set(names), (theme, mode)
        assert f'.bm[data-theme="{theme}"]' in css
    assert css.count("--bm-dark-bg:") == len(doc["themes"])
    assert css.count("--bm-light-bg:") == len(doc["themes"])
    # Default references are dark; only explicit light or auto on a light
    # device switches them. A device preference never overrides explicit dark.
    assert ".bm {\n  --bm-bg: var(--bm-dark-bg);" in css
    assert '.bm[data-mode="light"] {\n  --bm-bg: var(--bm-light-bg);' in css
    assert '@media (prefers-color-scheme: light) {\n  .bm[data-mode="auto"]' in css
    metadata = json.loads((ROOT / "plugins/dashboard-starter/themes.json").read_text())
    assert metadata == {"themes": list(doc["themes"]), "default_theme": "graphite", "default_mode": "dark"}
    assert '"theme_tokens.json"' in (ROOT / "pyproject.toml").read_text()


def test_font_files_and_licenses_match_official_release_pins():
    directory = ROOT / "ui-assets/fonts"
    manifest = json.loads((directory / "manifest.json").read_text())
    allowed = {"v1.9.2": "https://github.com/vercel/geist-font/releases/download/",
               "@ibm/plex-mono@2.5.0": "https://github.com/IBM/plex/releases/download/"}
    families = set()
    for pin in manifest["files"]:
        data = (directory / pin["file"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == pin["sha256"]
        assert pin["source_url"].startswith(allowed[pin["release_tag"]])
        assert pin["archive_path"] and len(pin["archive_sha256"]) == 64
        if "family" in pin:
            families.add(pin["family"])
            assert data.startswith(b"wOF2")
            assert b"SIL OPEN FONT LICENSE" in (directory / pin["license"]).read_bytes()
        else:
            assert b"SIL OPEN FONT LICENSE" in data
        assert (ROOT / "gate/static" / pin["file"]).read_bytes() == data
        assert (ROOT / "plugins/dashboard-starter/fonts" / pin["file"]).read_bytes() == data
    assert families == {"Geist", "Geist Mono", "IBM Plex Mono"}


def test_svg_compiler_strips_provenance_and_keeps_fixed_drawing_structure():
    example = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M1 1h4"/><metadata>c2pa signed payload</metadata></svg>'
    compiled = assets.stripped_svg(example)
    assert b"metadata" not in compiled and b"c2pa" not in compiled
    assert ET.fromstring(compiled)[0].attrib == {"d": "M1 1h4"}
    drawings = sorted((ROOT / "ui-assets/icons").glob("*.svg"))
    assert len(drawings) == 52
    for source in drawings:
        data = source.read_bytes()
        assert data == assets.stripped_svg(data)
        assert b"metadata" not in data and b"c2pa" not in data
        assert (ROOT / "gate/static" / ("icon-" + source.name)).read_bytes() == data
        assert (ROOT / "plugins/dashboard-starter/icons" / source.name).read_bytes() == data


@pytest.mark.parametrize("fragment", [b'<script>alert(1)</script>', b'<path onclick="go()"/>',
                                       b'<image href="https://example.com/a"/>'])
def test_svg_compiler_refuses_code_and_external_assets(fragment):
    with pytest.raises(ValueError):
        assets.stripped_svg(b'<svg xmlns="http://www.w3.org/2000/svg">' + fragment + b'</svg>')


def test_gate_generated_assets_are_flat_for_atomic_source_snapshot_compatibility():
    paths = [path for path in assets.outputs() if str(path).startswith("gate/")]
    assert all(path.parent == Path("gate/static") for path in paths)
    allowlist = json.loads((ROOT / "gate/static/assets.json").read_text())
    assert set(allowlist) == {path.name for path in paths} - {"assets.json"}
    assert {"tokens.css", "fonts.css", "Geist.woff2", "icon-key.svg"} <= set(allowlist)
