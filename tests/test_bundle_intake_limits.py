"""Bundle inspection: hard links are charged for the file they copy out as,
nesting depth is bounded, entries may not sit beneath links, and a scratch
directory that cannot be removed is reported without masking the result."""
from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from boxmunge import bundle
from boxmunge.bundle import BundleError, extract_bundle, inspect_bundle

from tests.bundle_helpers import SAFE_COMPOSE, manifest_text


def _dir(tar: tarfile.TarFile, name: str) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE
    tar.addfile(info)


def _file(tar: tarfile.TarFile, name: str, data: bytes = b"x", size: int | None = None) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data) if size is None else size
    tar.addfile(info, io.BytesIO(data) if size is None else None)


def _link(tar: tarfile.TarFile, name: str, target: str, hard: bool = False) -> None:
    info = tarfile.TarInfo(name)
    info.type = tarfile.LNKTYPE if hard else tarfile.SYMTYPE
    info.linkname = target
    tar.addfile(info)


def _bundle(path: Path, extra) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        _dir(tar, "myapp")
        _file(tar, "myapp/manifest.yml", manifest_text().encode())
        _file(tar, "myapp/compose.yml", SAFE_COMPOSE.encode())
        extra(tar)
    return path


def _out(tmp_path: Path) -> Path:
    dest = tmp_path / "out"
    dest.mkdir()
    return dest


def test_hard_links_are_charged_for_the_file_they_copy_out_as(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(bundle, "MAX_TOTAL_BYTES", 1000)

    def extra(t):
        _file(t, "myapp/big", b"x" * 400)
        for i in range(4):
            _link(t, f"myapp/l{i}", "myapp/big", hard=True)
    with pytest.raises(BundleError, match="expands to more than"):
        inspect_bundle(_bundle(tmp_path / "b.tar.gz", extra))


def test_a_hard_link_to_an_earlier_file_within_the_limit_is_kept(tmp_path) -> None:
    def extra(t):
        _file(t, "myapp/big", b"x" * 40)
        _link(t, "myapp/l", "myapp/big", hard=True)
    tree = extract_bundle(_bundle(tmp_path / "b.tar.gz", extra), _out(tmp_path))
    assert (tree / "l").read_bytes() == b"x" * 40


@pytest.mark.parametrize("target", ["myapp/later", "myapp/missing", "myapp"])
def test_a_hard_link_must_name_an_earlier_regular_file(tmp_path, target) -> None:
    def extra(t):
        _link(t, "myapp/l", target, hard=True)
        _file(t, "myapp/later")
    with pytest.raises(BundleError, match="hard link"):
        inspect_bundle(_bundle(tmp_path / "b.tar.gz", extra))


def test_a_negative_member_size_is_refused() -> None:
    info = tarfile.TarInfo("myapp/neg")
    info.size = -5
    with pytest.raises(BundleError, match="negative size"):
        list(bundle._limited_members([info]))  # type: ignore[arg-type]


def test_an_entry_nested_too_deep_is_refused_before_anything_is_written(
        tmp_path, monkeypatch) -> None:
    scratch = tmp_path / "var-tmp"
    scratch.mkdir()
    monkeypatch.setattr(bundle, "BUNDLE_SCRATCH", scratch)
    deep = "myapp/" + "/".join(["d"] * bundle.MAX_MEMBER_DEPTH) + "/f"
    path = _bundle(tmp_path / "b.tar.gz", lambda t: _file(t, deep))
    with pytest.raises(BundleError, match="path components"):
        extract_bundle(path, _out(tmp_path))
    assert list(scratch.iterdir()) == []
    with pytest.raises(BundleError, match="path components"):
        inspect_bundle(path)


def test_an_entry_at_the_depth_limit_is_accepted(tmp_path) -> None:
    deep = "myapp/" + "/".join(["d"] * (bundle.MAX_MEMBER_DEPTH - 2)) + "/f"
    inspect_bundle(_bundle(tmp_path / "b.tar.gz", lambda t: _file(t, deep)))


@pytest.mark.parametrize("hard", [False, True])
def test_an_entry_beneath_a_link_is_refused(tmp_path, hard) -> None:
    def extra(t):
        _file(t, "myapp/real")
        _link(t, "myapp/l", "real" if not hard else "myapp/real", hard=hard)
        _file(t, "myapp/l/inside")
    with pytest.raises(BundleError, match="beneath a link"):
        inspect_bundle(_bundle(tmp_path / "b.tar.gz", extra))


def test_scratch_that_cannot_be_removed_is_reported_not_raised(
        tmp_path, monkeypatch, capsys) -> None:
    scratch = tmp_path / "var-tmp"
    scratch.mkdir()
    monkeypatch.setattr(bundle, "BUNDLE_SCRATCH", scratch)

    def fail(path, **kw):
        raise OSError(40, "too deep", str(path))
    monkeypatch.setattr(bundle, "rmtree_nofollow", fail)
    tree = extract_bundle(_bundle(tmp_path / "b.tar.gz", lambda t: None), _out(tmp_path))
    assert (tree / "manifest.yml").is_file()
    assert "Remove it by hand" in capsys.readouterr().err


def test_a_name_with_a_nul_character_is_refused() -> None:
    info = tarfile.TarInfo("myapp/a\0b")
    with pytest.raises(BundleError, match="NUL"):
        bundle._check_members([info])
