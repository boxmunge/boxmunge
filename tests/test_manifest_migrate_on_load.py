# SPDX-License-Identifier: Apache-2.0
"""Manifests are migrated in memory on load; the writer never replaces a link.

A git project's manifest.yml is a symlink into its checkout, so an old
schema can never be migrated on disk: every reader migrates it instead,
and writing a manifest over a symlink is refused.
"""
from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from boxmunge.manifest import (
    CURRENT_SCHEMA_VERSION, ManifestError, ManifestTooNew, load_manifest,
    load_manifest_as_written, write_manifest,
)

V1 = {
    "schema_version": 1, "id": "01HZZZZZZZZZZZZZZZZZZZZZZZ", "project": "demo",
    "source": "git", "repo": "https://example.com/demo.git",
    "hosts": ["demo.example.com"],
    "services": {"web": {"port": 3000, "routes": [{"path": "/"}]}},
}


def _write(path: Path, manifest: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(manifest, sort_keys=False))
    return path


class TestMigrateOnLoad:
    def test_old_schema_is_migrated_in_memory(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "manifest.yml", V1)
        before = path.read_bytes()
        manifest = load_manifest(path)
        assert manifest["schema_version"] == CURRENT_SCHEMA_VERSION
        assert {k: v for k, v in manifest.items() if k != "schema_version"} == {
            k: v for k, v in V1.items() if k != "schema_version"}
        assert path.read_bytes() == before

    def test_absent_schema_version_is_read_as_1(self, tmp_path: Path) -> None:
        bare = {k: v for k, v in V1.items() if k != "schema_version"}
        path = _write(tmp_path / "manifest.yml", bare)
        assert load_manifest(path) == {**bare, "schema_version": CURRENT_SCHEMA_VERSION}

    def test_through_a_symlink(self, tmp_path: Path) -> None:
        target = _write(tmp_path / "repo" / "manifest.yml", V1)
        link = tmp_path / "manifest.yml"
        link.symlink_to(target)
        assert load_manifest(link)["schema_version"] == CURRENT_SCHEMA_VERSION
        assert link.is_symlink()

    @pytest.mark.parametrize("bad", [True, False, "2", 2.0, None, 0, -1])
    def test_a_stored_schema_version_that_is_not_a_positive_integer_is_damage(
        self, tmp_path: Path, bad: object,
    ) -> None:
        """A stored manifest passed validation at deploy; validation reads
        the author's file through load_manifest_as_written instead."""
        path = _write(tmp_path / "manifest.yml", {**V1, "schema_version": bad})
        with pytest.raises(ManifestError, match="damaged") as caught:
            load_manifest(path)
        assert not isinstance(caught.value, ManifestTooNew)
        assert load_manifest_as_written(path)["schema_version"] == bad

    @pytest.mark.parametrize("reserved", [
        {"identity": {}},
        {"services": {"web": {"port": 80, "routes": [{"path": "/", "gate": "required"}]}}},
    ])
    def test_a_stray_reserved_key_does_not_make_a_stored_manifest_too_new(
        self, tmp_path: Path, reserved: dict,
    ) -> None:
        """Deployed earlier on 0.13.x and ignored; only schema_version judges."""
        path = _write(tmp_path / "manifest.yml", {**V1, **reserved})
        assert load_manifest(path)["schema_version"] == CURRENT_SCHEMA_VERSION

    def test_a_newer_schema_is_refused_not_half_read(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "manifest.yml", {**V1, "schema_version": CURRENT_SCHEMA_VERSION + 1})
        with pytest.raises(ManifestError, match="up to 3"):
            load_manifest(path)

    def test_as_written_is_not_migrated(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "manifest.yml", V1)
        assert load_manifest_as_written(path)["schema_version"] == 1


class TestWriteManifest:
    def test_writes_a_regular_file(self, tmp_path: Path) -> None:
        path = _write(tmp_path / "manifest.yml", V1)
        write_manifest(path, {**V1, "schema_version": CURRENT_SCHEMA_VERSION})
        assert not path.is_symlink()
        assert load_manifest_as_written(path)["schema_version"] == CURRENT_SCHEMA_VERSION

    def test_refuses_a_symlink(self, tmp_path: Path) -> None:
        target = _write(tmp_path / "repo" / "manifest.yml", V1)
        before = target.read_bytes()
        link = tmp_path / "manifest.yml"
        link.symlink_to(target)
        with pytest.raises(ManifestError, match="is a symlink"):
            write_manifest(link, {**V1, "schema_version": CURRENT_SCHEMA_VERSION})
        assert link.is_symlink()
        assert target.read_bytes() == before
        assert list(tmp_path.glob(".manifest*")) == []

    def test_refuses_a_dangling_symlink(self, tmp_path: Path) -> None:
        link = tmp_path / "manifest.yml"
        link.symlink_to(tmp_path / "repo" / "gone.yml")
        with pytest.raises(ManifestError, match="is a symlink"):
            write_manifest(link, V1)
        assert link.is_symlink()
