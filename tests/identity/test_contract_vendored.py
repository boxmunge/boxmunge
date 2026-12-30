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


def test_provenance_names_the_tag_and_the_commit():
    """The tag isn't made yet: pin its tag object here too once it is."""
    text = (CONTRACT_DIR / "PROVENANCE.md").read_text()
    assert "contract-v2.12" in text
    assert "788ea72929f4cc8fb27be327eb8c9b2d57854034" in text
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


def _keywords(schema: dict):
    """Every keyword of a schema and of the schemas in it."""
    yield from (k for k in schema if not k.startswith("x-"))
    for key, value in schema.items():
        if key in ("properties", "$defs"):
            subs = list(value.values())
        elif key in ("allOf", "anyOf", "oneOf"):
            subs = value
        elif key in ("items", "additionalProperties", "propertyNames", "if", "then", "else", "not"):
            subs = [value]
        else:
            continue
        for sub in subs:
            if isinstance(sub, dict):
                yield from _keywords(sub)


def test_the_validator_knows_every_keyword_the_vendored_schemas_use():
    from boxmunge.identity import contract_schema as cs
    used = {k for p in cs.SCHEMA_DIR.glob("*.json") if p.name != "index.json"
            for k in _keywords(json.loads(p.read_text()))}
    assert "else" in used
    assert used - cs._VALIDATING - cs._ANNOTATIONS == set()
    assert [v.keyword for v in cs._matches({}, {"minProperties": 1}, "")] == ["minProperties"]
    assert cs._matches({"a": 1}, {"minProperties": 1}, "") == []


def test_a_health_warning_names_a_realm_only_when_its_start_up_failed():
    from boxmunge.identity import contract_schema as cs
    item = cs.load("health.result.json")["properties"]["warnings"]["items"]
    realm_id = "rlm_" + "0" * 26
    failed, starting = ({"code": c, "message": "x."} for c in ("realm_start_up_failed", "admin_starting"))
    assert [v.keyword for v in cs._matches(failed, item, "")] == ["required"]
    assert [v.keyword for v in cs._matches(starting | {"realm_id": realm_id}, item, "")] == ["not"]
    assert cs._matches(starting, item, "") == cs._matches(failed | {"realm_id": realm_id}, item, "") == []
