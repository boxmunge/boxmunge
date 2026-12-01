# SPDX-License-Identifier: Apache-2.0
"""Bundle input and extraction under a deploy who swaps names meanwhile.

F04: the archive is read through one no-follow, non-blocking open of a
plain regular file, so a link or FIFO swapped in for it (or a link for its
directory) is refused at once. F03: tarfile extracts into root-private
scratch, and the tree is then copied into the deploy-writable destination
with every entry made O_EXCL|O_NOFOLLOW beneath a descriptor, so a name
deploy plants there is refused, never written through."""
from __future__ import annotations

import ast
import inspect
import io
import os
import tarfile
from pathlib import Path

import pytest

from boxmunge import bundle, fs_tree, fs_walk
from boxmunge.bundle import BundleError, extract_bundle, inspect_bundle

P = "myapp"


@pytest.fixture
def as_root(monkeypatch) -> None:
    monkeypatch.setattr(fs_walk, "_trusted_dir",
                        lambda st: st.st_uid == 0 and not st.st_mode & 0o022)


def _bundle(path: Path) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for name, data in ((f"{P}/compose.yml", b"services: {}\n"),
                           (f"{P}/app/main.py", b"print()\n")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return path


@pytest.fixture
def victim(tmp_path) -> Path:
    v = tmp_path / "victim"
    v.mkdir()
    (v / "compose.yml").write_text("keep")
    (v / "main.py").write_text("keep")
    return v


@pytest.mark.parametrize("kind", ["fifo", "symlink"])
def test_a_bundle_swapped_for_a_fifo_or_link_is_refused_at_once(tmp_path, victim, kind) -> None:
    b = tmp_path / "inbox" / "b.tar.gz"
    b.parent.mkdir()
    if kind == "fifo":
        os.mkfifo(b)
    else:
        b.symlink_to(_bundle(tmp_path / "real.tar.gz"))
    for call in (inspect_bundle, lambda p: extract_bundle(p, tmp_path / "out")):
        with pytest.raises(BundleError, match="not a plain regular file"):
            call(b)


def test_a_linked_inbox_directory_is_refused(tmp_path, as_root) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    _bundle(outside / "b.tar.gz")
    (tmp_path / "inbox").symlink_to(outside)
    with pytest.raises(BundleError, match="Cannot open bundle"):
        inspect_bundle(tmp_path / "inbox" / "b.tar.gz")


def test_the_archive_is_opened_once_for_inspection_and_extraction(tmp_path, monkeypatch) -> None:
    opened = []
    real = bundle.open_regular_nofollow
    monkeypatch.setattr(bundle, "open_regular_nofollow",
                        lambda *a, **k: opened.append(a[0]) or real(*a, **k))
    extract_bundle(_bundle(tmp_path / "b.tar.gz"), tmp_path / "out")
    assert len(opened) == 1


def _plant(kind: str, dest: Path, victim: Path) -> None:
    top = dest / P
    top.mkdir(parents=True, exist_ok=True)
    if kind == "final symlink":
        (top / "compose.yml").symlink_to(victim / "compose.yml")
    elif kind == "intermediate symlink":
        (top / "app").symlink_to(victim)
    elif kind == "hard link":
        os.link(victim / "compose.yml", top / "compose.yml")
    elif kind == "fifo":
        os.mkfifo(top / "compose.yml")


@pytest.mark.parametrize("kind", ["final symlink", "intermediate symlink", "hard link", "fifo"])
def test_an_entry_planted_during_the_install_is_refused(tmp_path, victim, monkeypatch,
                                                        kind) -> None:
    """Deploy plants a name in the destination after the archive's checks
    and before root makes that entry: refused (EEXIST), promptly, and the
    victim is unchanged."""
    dest = tmp_path / "incoming"
    real_entry = fs_tree.copy_entry_nofollow
    planted = []

    def plant_first(src_fd, name, dest_fd):
        if not planted:
            planted.append(True)
            _plant(kind, dest, victim)
        real_entry(src_fd, name, dest_fd)
    monkeypatch.setattr(fs_tree, "copy_entry_nofollow", plant_first)
    with pytest.raises(FileExistsError):
        extract_bundle(_bundle(tmp_path / "b.tar.gz"), dest)
    assert (victim / "compose.yml").read_text() == "keep"
    assert (victim / "main.py").read_text() == "keep"
    assert sorted(p.name for p in victim.iterdir()) == ["compose.yml", "main.py"]


def test_a_top_directory_planted_as_a_link_is_refused(tmp_path, victim) -> None:
    dest = tmp_path / "incoming"
    dest.mkdir()
    (dest / P).symlink_to(victim)
    with pytest.raises(FileExistsError):
        extract_bundle(_bundle(tmp_path / "b.tar.gz"), dest)
    assert sorted(p.name for p in victim.iterdir()) == ["compose.yml", "main.py"]


def test_extraction_scratch_is_root_private_and_removed(tmp_path, monkeypatch) -> None:
    """Disk-backed /var/tmp, never a tmpfs /tmp, and never deploy's tree."""
    calls = [n for n in ast.walk(ast.parse(inspect.getsource(bundle.extract_bundle)))
             if isinstance(n, ast.Call) and ast.unparse(n.func) == "tempfile.mkdtemp"]
    assert calls and all(ast.unparse(k.value) == "BUNDLE_SCRATCH"
                         for c in calls for k in c.keywords if k.arg == "dir")
    assert bundle.BUNDLE_SCRATCH == Path("/var/tmp")
    made = []
    real = bundle.tempfile.mkdtemp
    monkeypatch.setattr(bundle.tempfile, "mkdtemp",
                        lambda **k: made.append(real(**k)) or made[-1])
    tree = extract_bundle(_bundle(tmp_path / "b.tar.gz"), tmp_path / "out")
    assert (tree / "app" / "main.py").read_text() == "print()\n"
    assert made and not os.path.exists(made[0])
    assert Path(made[0]).parent.resolve() == Path("/var/tmp").resolve()


def test_a_missing_scratch_directory_is_refused(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(bundle, "BUNDLE_SCRATCH", tmp_path / "var-tmp")
    with pytest.raises(BundleError, match="var-tmp is missing"):
        extract_bundle(_bundle(tmp_path / "b.tar.gz"), tmp_path / "out")
    assert not (tmp_path / "out").exists()
