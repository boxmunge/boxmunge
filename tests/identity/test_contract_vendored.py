# SPDX-License-Identifier: Apache-2.0
"""The vendored contract v2 is the tagged copy, byte for byte.

A change here means a new contract version was vendored on purpose: update
PROVENANCE.md (tag, tag object, commit) and these hashes in the same commit.
"""
import hashlib
import json
from pathlib import Path

import boxmunge.identity as identity_pkg

CONTRACT_DIR = Path(identity_pkg.__file__).parent / "contract_v2"

# sha256 of every file under contract/v2 at the tag, checked in so CI needs no network.
_MANIFEST = json.loads((Path(__file__).parent / "contract_v2_tag_manifest.json").read_text())
PINNED_SHA256 = _MANIFEST["sha256"]


def test_every_vendored_file_matches_its_pin():
    found = {
        p.relative_to(CONTRACT_DIR).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in CONTRACT_DIR.rglob("*")
        if p.is_file() and p.name != "PROVENANCE.md" and "__pycache__" not in p.parts
    }
    assert found == PINNED_SHA256


def test_manifest_is_for_the_pinned_tag():
    text = (CONTRACT_DIR / "PROVENANCE.md").read_text()
    assert _MANIFEST["tag"] in text and _MANIFEST["commit"] in text


def test_provenance_names_tag_and_both_shas():
    text = (CONTRACT_DIR / "PROVENANCE.md").read_text()
    assert "contract-v2.4" in text
    assert "02531a9a5c77f9bccb1f7d46b0ac1b5d52e31dbb" in text
    assert "a2ccc12d4601f4e8b701e6884603998868a2d538" in text
    assert PINNED_SHA256["CONTRACT.md"] in text   # the sha256 the pin was cut from


def test_brand_limits_in_model_equal_the_vendored_schema():
    from boxmunge.identity import contract_schema as cs
    from boxmunge.identity import model
    common = cs.load("common.json")["$defs"]
    brand = common["brand"]["properties"]
    assert model.BRAND_TEXT_LIMITS == {s: v["maxLength"] for s, v in common["brand_text"]["properties"].items()}
    assert list(model.BRAND_COLOR_KEYS) == brand["colors"]["required"]
    assert list(model.BRAND_FONTS) == brand["font"]["enum"]
    assert list(model.BRAND_RADII) == brand["radius"]["enum"]
    description = cs.load("asset.put.args.json")["properties"]["data"]["description"]
    assert f"{model.BRAND_IMAGE_MAX_BYTES:,} bytes" in description
