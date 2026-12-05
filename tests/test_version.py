"""Tests for boxmunge version tracking."""

from pathlib import Path

from boxmunge.version import (
    parse_version_string, format_version_string, read_installed_version,
    write_installed_version, FALLBACK_VERSION,
)
from boxmunge.paths import BoxPaths


class TestParseVersion:
    def test_parses_full_version(self) -> None:
        semver, commit = parse_version_string("0.2.0+abc1234")
        assert semver == "0.2.0"
        assert commit == "abc1234"

    def test_parses_semver_only(self) -> None:
        semver, commit = parse_version_string("0.1.2")
        assert semver == "0.1.2"
        assert commit is None

    def test_parses_empty_returns_fallback(self) -> None:
        semver, commit = parse_version_string("")
        assert semver == FALLBACK_VERSION
        assert commit is None


class TestFormatVersion:
    def test_with_commit(self) -> None:
        assert format_version_string("0.2.0", "abc1234") == "0.2.0+abc1234"

    def test_without_commit(self) -> None:
        assert format_version_string("0.2.0") == "0.2.0"


class TestInstalledVersion:
    def test_write_and_read(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path / "bm")
        paths.config.mkdir(parents=True)
        write_installed_version(paths, "0.2.0", "abc1234")
        version = read_installed_version(paths)
        assert version == "0.2.0+abc1234"

    def test_missing_file_returns_fallback(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path / "bm")
        version = read_installed_version(paths)
        assert version == FALLBACK_VERSION


class TestVersionRecordOwnership:
    """The record is root:deploy 0640: the shim's capability-less root reads it
    as owner, deploy through the group. Written as deploy:deploy 0600 (what
    every root-run write used to leave) it blocks the next release's check."""

    def test_root_write_is_root_owned_group_deploy_0640(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import boxmunge.fs_nofollow as fsn
        seen: dict[str, object] = {}

        def fake_write(path, content, mode=None, owner=None, **kw):
            seen.update(path=path, content=content, mode=mode, owner=owner)

        monkeypatch.setattr(fsn, "running_as_root", lambda: True)
        monkeypatch.setattr(fsn, "deploy_ids", lambda: (1001, 1002))
        monkeypatch.setattr("boxmunge.fileutil.atomic_write_bytes", fake_write)
        paths = BoxPaths(root=tmp_path / "bm")
        write_installed_version(paths, "0.11.12", "abc1234")
        assert seen["path"] == paths.version_file
        assert seen["content"] == b"0.11.12+abc1234\n"
        assert seen["mode"] == 0o640
        assert seen["owner"] == (0, 1002)

    def test_off_a_box_the_file_is_the_writers_with_0640(self, tmp_path: Path) -> None:
        paths = BoxPaths(root=tmp_path / "bm")
        paths.config.mkdir(parents=True)
        write_installed_version(paths, "0.11.12")
        assert paths.version_file.stat().st_mode & 0o777 == 0o640
