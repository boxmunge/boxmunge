# SPDX-License-Identifier: Apache-2.0
"""Schema 5 manifests are neither migrated down nor rewritten by an upgrade;
schema 3 round-trips byte-identical."""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from boxmunge.commands.upgrade_steps import ManifestMigration, _migrated
from boxmunge.manifest import (
    CURRENT_SCHEMA_VERSION, MAX_SCHEMA_VERSION, load_manifest, validate_manifest,
)
from boxmunge.upgrade_exclusions import migrate_one
from tests.identity.test_manifest_identity import V5
from tests.test_upgrade_cmd import _write_manifest, paths_stub  # noqa: F401  (fixture)


def _v3() -> dict:
    m = yaml.safe_load(yaml.safe_dump(V5))
    m.pop("identity")
    m["schema_version"] = 3
    m["services"]["web"]["routes"].pop(1)
    return m


def test_versions() -> None:
    assert (CURRENT_SCHEMA_VERSION, MAX_SCHEMA_VERSION) == (3, 5)


@pytest.mark.parametrize("make, name", [(_v3, "v3"), (lambda: V5, "v5")])
def test_migrated_is_none_and_nothing_is_written(paths_stub, make, name) -> None:  # noqa: F811
    manifest = make()
    assert validate_manifest(manifest, "shop", lenient_values=True)[0] == []
    assert _migrated(Path("/x/shop"), manifest) is None
    mf = _write_manifest(paths_stub, "shop", manifest)
    before = mf.read_bytes()
    result = migrate_one(paths_stub, mf.parent)
    migration = ManifestMigration()
    if result == "written":
        migration.written.append("shop")
    assert result is None and migration.written == []
    assert mf.read_bytes() == before


def test_schema5_loads_unchanged_with_identity_intact(tmp_path: Path) -> None:
    path = tmp_path / "manifest.yml"
    path.write_text(yaml.safe_dump(V5, sort_keys=False))
    loaded = load_manifest(path)
    assert loaded["schema_version"] == 5 and loaded["identity"] == V5["identity"]
    assert validate_manifest(loaded, "shop")[0] == []


@pytest.mark.parametrize("version", ["5", 5.0, True, None, [5]])
def test_a_non_integer_version_does_not_raise_in_the_comparison(version) -> None:
    manifest = {**_v3(), "schema_version": version}
    try:
        _migrated(Path("/x/shop"), manifest)
    except TypeError as exc:  # the comparison itself must not be the failure
        pytest.fail(f"comparison raised: {exc}")
    except Exception:
        pass  # migration of a malformed version may refuse; validation reports it
