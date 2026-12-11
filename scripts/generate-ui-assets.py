#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compile first-party UI tokens and local assets, without third-party tools.

Run from the repository with --check in CI. --import-design imports the reviewed
design's tokens and drawings; SVG provenance metadata never enters ship files.
Fonts are separately pinned to official upstream release archives.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from boxmunge.theme_compile import token_css

TOKENS = Path("src/boxmunge/theme_tokens.json")
SVG = "http://www.w3.org/2000/svg"
ET.register_namespace("", SVG)


def stripped_svg(data: bytes) -> bytes:
    root = ET.fromstring(data)
    if root.tag != f"{{{SVG}}}svg":
        raise ValueError("Expected an SVG drawing")
    for parent in root.iter():
        for child in list(parent):
            if child.tag.rsplit("}", 1)[-1] == "metadata":
                parent.remove(child)
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1] in {"script", "foreignObject", "image"}:
            raise ValueError("Drawings cannot load scripts, markup or images")
        if any(key.lower().startswith("on") or key.rsplit("}", 1)[-1] == "href"
               for key in node.attrib):
            raise ValueError("Drawings cannot contain handlers or external references")
    return ET.tostring(root, encoding="utf-8") + b"\n"


def outputs(root=ROOT) -> dict[Path, bytes]:
    document = json.loads((root / TOKENS).read_text())
    css = token_css(document)
    metadata = (json.dumps({"themes": list(document["themes"]),
        "default_theme": "graphite", "default_mode": "dark"}, indent=2) + "\n").encode()
    font_dir = root / "ui-assets/fonts"
    manifest = json.loads((font_dir / "manifest.json").read_text())
    files, faces = {}, []
    for entry in manifest["files"]:
        name = entry["file"]
        if Path(name).name != name:
            raise ValueError("A font pin must name a plain file")
        data = (font_dir / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise ValueError(f"Font/license hash changed: {name}")
        files[name] = data
        if "family" in entry:
            if not data.startswith(b"wOF2"):
                raise ValueError(f"Expected WOFF2 font: {name}")
            faces.append((entry["family"], entry["weight"], name))
    result = {}
    for prefix, flat in (("gate/static", True), ("plugins/dashboard-starter", False)):
        dest = Path(prefix)
        result[dest / "tokens.css"] = css
        result[dest / "themes.json"] = metadata
        font_prefix = "" if flat else "fonts/"
        rules = ["/* Generated local fonts; hashes and official sources: ui-assets/fonts/manifest.json. */"]
        for family, weight, name in faces:
            rules.append("@font-face { " + f'font-family: "{family}"; font-style: normal; '
                + f'font-weight: {weight}; font-display: swap; src: url("{font_prefix}{name}") format("woff2");' + " }")
        result[dest / "fonts.css"] = ("\n".join(rules) + "\n").encode()
        for name, data in files.items():
            result[dest / (font_prefix + name)] = data
        result[dest / (font_prefix + "manifest.json")] = (font_dir / "manifest.json").read_bytes()
        for source in sorted((root / "ui-assets/icons").glob("*.svg")):
            name = "icon-" + source.name if flat else "icons/" + source.name
            result[dest / name] = stripped_svg(source.read_bytes())
        noise = root / "ui-assets/tex/noise.svg"
        result[dest / ("noise.svg" if flat else "tex/noise.svg")] = stripped_svg(noise.read_bytes())
    gate_files = [p.name for p in result if p.parent == Path("gate/static")]
    result[Path("gate/static/assets.json")] = (json.dumps(sorted(gate_files), indent=2) + "\n").encode()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--import-design", type=Path)
    args = parser.parse_args()
    if args.import_design:
        if args.check:
            parser.error("--check cannot import a design")
        (ROOT / TOKENS).write_bytes((args.import_design / "tokens.json").read_bytes())
        for folder in ("icons", "tex"):
            target = ROOT / "ui-assets" / folder
            target.mkdir(parents=True, exist_ok=True)
            for source in sorted((args.import_design / folder).glob("*.svg")):
                (target / source.name).write_bytes(stripped_svg(source.read_bytes()))
    stale = []
    for path, data in outputs().items():
        dest = ROOT / path
        if args.check:
            if not dest.is_file() or dest.read_bytes() != data:
                stale.append(str(path))
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    if stale:
        parser.exit(1, "Generated UI assets are stale; run scripts/generate-ui-assets.py:\n" + "\n".join(stale) + "\n")


if __name__ == "__main__":
    main()
