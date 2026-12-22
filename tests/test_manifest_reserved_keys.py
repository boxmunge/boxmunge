# SPDX-License-Identifier: Apache-2.0
"""`identity:` at the top level and `gate:` on a route need a project manifest at
schema_version 5, and are refused in a plugin manifest at any schema; any other
key this boxmunge does not read draws a warning naming it (an error at schema 5)."""
from __future__ import annotations

import copy
import re
from pathlib import Path

import pytest
import yaml

from boxmunge.manifest import validate_manifest
from boxmunge.plugin_manifest import problems, release_manifest
from tests.test_plugin_manifest import document

REPO = Path(__file__).resolve().parent.parent
BASE = {
    "schema_version": 3, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "source": "bundle",
    "project": "demo", "hosts": ["demo.example.com"],
    "services": {"web": {"port": 3000, "smoke": "x.sh", "limits": {"memory": "1g"},
                         "routes": [{"path": "/"}]}},
}
FIX = ("is for projects; plugin hosts use the operator gate. "
       "Remove it from the plugin manifest.")
IDENTITY = f"`identity:` {FIX}"
GATE = f"route `gate:` {FIX}"


def _gated(manifest: dict) -> dict:
    manifest["services"]["web"]["routes"][0]["gate"] = "required"
    return manifest


def test_the_base_is_valid() -> None:
    assert validate_manifest(copy.deepcopy(BASE), "demo") == ([], [])


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_project_identity_below_schema5_names_schema5(schema: int) -> None:
    errors, _ = validate_manifest({**copy.deepcopy(BASE), "schema_version": schema,
                                   "identity": {}}, "demo")
    assert any("`identity:` requires schema_version: 5" in e for e in errors), errors


@pytest.mark.parametrize("schema", [1, 2, 3])
def test_project_route_gate_below_schema5_names_schema5(schema: int) -> None:
    manifest = _gated({**copy.deepcopy(BASE), "schema_version": schema})
    errors, _ = validate_manifest(manifest, "demo", lenient_values=True)
    assert any("A route `gate:` requires schema_version: 5" in e for e in errors), errors


def test_project_schema4_is_refused() -> None:
    errors, _ = validate_manifest({**copy.deepcopy(BASE), "schema_version": 4}, "demo")
    assert any("skip schema_version 4; use schema_version 5" in e for e in errors)


def test_both_are_refused_below_schema5_without_a_block() -> None:
    manifest = _gated({**copy.deepcopy(BASE), "identity": {}})
    errors, warnings = validate_manifest(manifest, "demo")
    assert errors.count("`identity:` requires schema_version: 5, but this manifest has "
                        "schema_version 3. Set schema_version: 5.") == 1
    assert not any("ignores identity" in w for w in warnings)


def test_plugin_identity_is_refused() -> None:
    manifest = {**document(), "identity": {}}
    with pytest.raises(ValueError, match="^" + re.escape(IDENTITY) + "$"):
        release_manifest(manifest)
    assert IDENTITY in validate_manifest(manifest, "dashboard")[0]


@pytest.mark.parametrize("schema", [3, 4])
def test_plugin_identity_and_gate_refused_at_every_schema(schema: int) -> None:
    for edit in (lambda m: m.update(identity={}), lambda m: m["plugin"]["routes"].update(gate="required")):
        manifest = document(schema)
        edit(manifest)
        with pytest.raises(ValueError, match="plugin hosts use the operator gate"):
            release_manifest(manifest)
        assert any("plugin hosts use the operator gate" in e for e in validate_manifest(manifest, "dashboard")[0])


@pytest.mark.parametrize("schema", [3, 4])
def test_plain_plugin_manifest_still_accepted(schema: int) -> None:
    manifest = document(schema)
    release_manifest(manifest)
    assert problems(manifest) == []
    assert not any("operator gate" in e for e in validate_manifest(manifest, "dashboard")[0])


def test_plugin_route_gate_is_refused() -> None:
    manifest = document()
    manifest["plugin"]["routes"]["gate"] = "required"
    with pytest.raises(ValueError, match="route `gate:` is for projects; plugin hosts use the operator gate"):
        release_manifest(manifest)
    assert problems(manifest) == [GATE]
    errors, _ = validate_manifest(manifest, "dashboard")
    assert errors.count(GATE) == 1


def test_an_unknown_top_level_key_is_a_warning_naming_it() -> None:
    errors, warnings = validate_manifest({**copy.deepcopy(BASE), "zeta": 1, "alpha": {}},
                                         "demo")
    assert errors == []
    assert warnings == ["this boxmunge ignores alpha", "this boxmunge ignores zeta"]


def test_plugin_keys_are_known_only_in_a_plugin_manifest() -> None:
    _, warnings = validate_manifest({**copy.deepcopy(BASE), "build": {}}, "demo")
    assert warnings == ["this boxmunge ignores build"]
    manifest = {**document(), "build": {"network": "none"}, "extra": 1}
    errors, warnings = validate_manifest(manifest, "dashboard")
    assert "this boxmunge ignores extra" in warnings
    assert not any("ignores build" in w or "ignores plugin" in w for w in warnings)


@pytest.mark.parametrize("path", sorted(
    p for pattern in ("plugins/*/manifest.yml", "sample-project/manifest.yml",
                      "canary/manifest.yml", "services/*/manifest.yml",
                      "tests/fixtures/**/manifest*.yml", "tests/integration/*/manifest.yml",
                      "cli/src/boxmunge_cli/templates/manifest.yml")
    for p in REPO.glob(pattern)), ids=lambda p: str(p.relative_to(REPO)))
def test_shipped_manifests_draw_no_reserved_or_unknown_key_finding(path: Path) -> None:
    manifest = yaml.safe_load(path.read_text())
    errors, warnings = validate_manifest(manifest, manifest.get("project", ""))
    assert not [e for e in errors if "plugin hosts use the operator gate" in e]
    assert not [w for w in warnings if w.startswith("this boxmunge ignores")]
