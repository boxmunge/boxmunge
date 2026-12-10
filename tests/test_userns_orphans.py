"""Anonymous data is durably archived and verified before Docker may remove it."""
from __future__ import annotations

import os
import shutil
import stat
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.userns import orphans as ar
from boxmunge.userns.commit import _old_volumes_with_data
from boxmunge.userns.inventory import Inventory, VolumeEntry
from boxmunge.userns.journal import FORWARD, Journal

NAME = "a" * 64


@pytest.fixture
def orphan(tmp_path, monkeypatch):
    root = tmp_path / "docker"
    source = root / "volumes" / NAME / "_data"
    source.mkdir(parents=True)
    (source / "rows").write_bytes(b"retained database rows")
    entry = VolumeEntry(NAME, "local", {}, {}, str(source), False, True, True)
    inv = Inventory("overlay2", "", str(root), "29.0", volumes=[entry])
    journal = Journal(FORWARD, "started", 1048576)
    calls = []
    present = {NAME}
    crash = {}

    def run(cmd, **kwargs):
        calls.append(cmd)
        stage = "create" if "--create" in cmd else "verify" if cmd[:2] == ["tar", "-tf"] else cmd[2]
        if crash.pop(stage, False):
            if stage == "create":
                Path(cmd[cmd.index("--file") + 1]).write_bytes(b"incomplete")
            raise RuntimeError(f"power cut during {stage}")
        if stage == "create":
            target = Path(cmd[cmd.index("--file") + 1])
            with tarfile.open(target, "w") as tar:
                tar.add(source, arcname=".")
        elif stage == "verify":
            with tarfile.open(cmd[-1]) as tar:
                tar.getmembers()
        elif stage == "ls":
            return SimpleNamespace(stdout="\n".join(present))
        elif stage == "rm":
            present.remove(cmd[-1])
            shutil.rmtree(source)
        return SimpleNamespace(stdout="")

    monkeypatch.setattr(ar, "_run", run)
    return inv, journal, calls, crash, source


def _run(paths, orphan, save=None):
    inv, journal, calls, _, _ = orphan
    return ar.archive_orphans(paths, inv, journal,
                              save or (lambda: calls.append(["journal"])))


def test_orphan_archive_is_private_verified_and_journalled_before_removal(paths, orphan,
                                                                         capsys):
    inv, journal, calls, _, source = orphan
    size = ar.archive_bytes(inv)
    archive, = _run(paths, orphan)
    assert archive == paths.upgrade_root / "userns-orphans" / f"{NAME}.tar"
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert archive.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(archive.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(paths.upgrade_root.stat().st_mode) == 0o700
    assert {"--numeric-owner", "--xattrs", "--acls", "--one-file-system"} <= set(calls[0])
    assert calls[1][:2] == ["tar", "-tf"]
    assert calls.index(["journal"]) < calls.index(["docker", "volume", "rm", NAME])
    assert journal.items[f"orphan:{NAME}"] == f"archived {archive} {archive.stat().st_size}"
    assert ar.orphan_paths(journal) == [archive]
    assert size >= archive.stat().st_size
    with tarfile.open(archive) as tar:
        assert tar.extractfile("./rows").read() == b"retained database rows"
    assert str(archive) in capsys.readouterr().out
    assert not source.exists()
    assert not _old_volumes_with_data(Path(inv.root))


@pytest.mark.parametrize("stage", ["create", "verify"])
def test_interrupted_or_unverified_archive_never_removes_volume_and_is_rearchived(
        paths, orphan, stage):
    _, journal, calls, crash, source = orphan
    crash[stage] = True
    with pytest.raises(RuntimeError, match="power cut"):
        _run(paths, orphan)
    assert source.exists() and not journal.items
    assert not any(c[:3] == ["docker", "volume", "rm"] for c in calls)
    calls.clear()
    _run(paths, orphan)
    assert "--create" in calls[0]
    assert not source.exists()


def test_unjournalled_complete_archive_is_made_again_after_a_kill(paths, orphan):
    _, journal, calls, _, source = orphan

    def killed_save():
        raise RuntimeError("kill before journal save")

    with pytest.raises(RuntimeError, match="kill before"):
        _run(paths, orphan, killed_save)
    assert source.exists()
    journal.items.clear()  # the durable journal did not gain the item
    calls.clear()
    _run(paths, orphan)
    assert "--create" in calls[0]


def test_kill_before_remove_reverifies_recorded_archive_on_resume(paths, orphan):
    _, journal, calls, crash, source = orphan
    crash["rm"] = True
    with pytest.raises(RuntimeError, match="power cut"):
        _run(paths, orphan)
    assert source.exists() and f"orphan:{NAME}" in journal.items
    calls.clear()
    _run(paths, orphan)
    assert calls[0][:2] == ["tar", "-tf"]
    assert not any("--create" in c for c in calls)
    assert not source.exists()


def test_resume_after_remove_accepts_a_stale_inventory_without_removing_twice(paths, orphan):
    _run(paths, orphan)
    calls = orphan[2]
    calls.clear()
    _run(paths, orphan)
    assert calls[0][:2] == ["tar", "-tf"]
    assert not any(c[:3] == ["docker", "volume", "rm"] for c in calls)


def test_corrupt_recorded_archive_never_removes_volume(paths, orphan):
    _, _, calls, crash, source = orphan
    crash["rm"] = True
    with pytest.raises(RuntimeError):
        _run(paths, orphan)
    archive = paths.upgrade_root / "userns-orphans" / f"{NAME}.tar"
    archive.write_bytes(b"truncated")
    calls.clear()
    with pytest.raises(ar.OrphanError, match="volume was not removed"):
        _run(paths, orphan)
    assert source.exists()
    assert not calls


def test_recorded_archive_with_an_extra_hardlink_is_refused(paths, orphan, tmp_path):
    _, _, calls, crash, source = orphan
    crash["rm"] = True
    with pytest.raises(RuntimeError):
        _run(paths, orphan)
    archive = paths.upgrade_root / "userns-orphans" / f"{NAME}.tar"
    os.link(archive, tmp_path / "other-name")
    calls.clear()
    with pytest.raises(OSError, match="not a plain regular file"):
        _run(paths, orphan)
    assert source.exists() and not calls


@pytest.mark.parametrize("change", ["attached", "named", "empty"])
def test_only_unattached_anonymous_volumes_with_data_are_archived(paths, orphan, change):
    entry = orphan[0].volumes[0]
    if change == "attached":
        entry.attached = True
    elif change == "named":
        entry.anonymous = False
    else:
        entry.has_data = False
    assert ar.archive_bytes(orphan[0]) == 0
    assert _run(paths, orphan) == []
    assert not orphan[2] and not paths.upgrade_root.exists()


def test_sparse_file_logical_size_and_headers_are_counted(orphan):
    inv, _, _, _, source = orphan
    sparse = source / "sparse"
    with sparse.open("wb") as f:
        f.truncate(8 * 1024 * 1024)
    assert ar.archive_bytes(inv) > sparse.stat().st_size


def test_large_extended_attributes_are_counted(orphan, monkeypatch):
    inv = orphan[0]
    monkeypatch.setattr(ar.os, "listxattr", lambda *a, **kw: [], raising=False)
    without = ar.archive_bytes(inv)
    monkeypatch.setattr(ar.os, "listxattr", lambda *a, **kw: ["user.backup"])
    monkeypatch.setattr(ar.os, "getxattr", lambda *a, **kw: b"x" * 65536, raising=False)
    assert ar.archive_bytes(inv) >= without + 2 * 65536


def test_space_recheck_handles_inventory_of_an_already_removed_orphan(paths, orphan):
    _run(paths, orphan)
    assert ar.archive_bytes(orphan[0]) == 0


@pytest.mark.parametrize("part", ["upgrade-root", "userns-orphans"])
def test_archive_directory_must_be_private(paths, orphan, part):
    paths.upgrade_root.mkdir(mode=0o700)
    target = paths.upgrade_root
    if part == "userns-orphans":
        target = target / part
        target.mkdir(mode=0o700)
    target.chmod(0o755)
    with pytest.raises(Exception, match="mode 0700"):
        _run(paths, orphan)
    assert orphan[4].exists() and not orphan[2]


@pytest.mark.parametrize("part", ["volume", "data", "partial"])
def test_archive_never_follows_source_or_partial_symlinks(paths, orphan, tmp_path, part):
    _, _, calls, _, source = orphan
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    if part == "partial":
        directory = paths.upgrade_root / "userns-orphans"
        ar.ensure_dir(directory)
        (directory / f"{NAME}.partial").symlink_to(elsewhere / "victim")
    else:
        target = source if part == "data" else source.parent
        shutil.rmtree(target)
        target.symlink_to(elsewhere, target_is_directory=True)
    with pytest.raises(ar.OrphanError, match="not a real directory|not root's regular file"):
        _run(paths, orphan)
    assert not calls


def test_data_owners_are_preserved_while_unprotected_ancestors_refuse(paths, orphan):
    source = orphan[4]
    source.parent.chmod(0o777)
    with pytest.raises(ar.OrphanError, match="not writable"):
        _run(paths, orphan)
    assert not orphan[2]


@pytest.mark.parametrize("field,value", [("name", "../outside"), ("driver", "nfs"),
                                         ("options", {"device": "/outside"}),
                                         ("mountpoint", "/outside")])
def test_only_expected_local_volume_data_is_read(paths, orphan, field, value):
    setattr(orphan[0].volumes[0], field, value)
    with pytest.raises(ar.OrphanError):
        _run(paths, orphan)
    assert not orphan[2]


def test_operations_restore_recipe_matches_how_the_archive_is_written(paths, orphan) -> None:
    """The archive is pax with numeric owners, xattrs and ACLs; the documented
    restore keeps all three, and on a remapped box extracts inside a container
    so the daemon shifts the owners."""
    _run(paths, orphan)
    create = next(c for c in orphan[2] if "--create" in c)
    assert {"--numeric-owner", "--xattrs", "--acls", "--format=pax"} <= set(create)
    assert create[-1] == "."  # paths start at ./, extracted into the volume's root
    doc = (Path(__file__).parents[1] / "docs/on-server/OPERATIONS.md").read_text()
    recipe = doc[doc.index("To get an orphan's data back"):]
    recipe = recipe[:recipe.index("For a\ndisk-space refusal")]
    extracts = [block for block in recipe.split("```")[1::2] if "--extract" in block]
    assert len(extracts) == 2
    for block in extracts:
        for option in ("--numeric-owner", "--same-owner", "--same-permissions", "--xattrs",
                       "--xattrs-include='*'", "--acls"):
            assert option in block, (option, block)
    remapped, unremapped = extracts
    # sudo, not the caller's shell, opens the root-only archive.
    assert "sudo cat /opt/boxmunge/upgrade-root/userns-orphans/<id>.tar \\\n    | sudo docker run" in remapped
    assert "<" not in remapped.replace("<new-volume>", "").replace("<id>", "")
    assert "--rm -i --network none -v <new-volume>:/data" in remapped
    assert "--file - --directory /data" in remapped
    assert "docker run" not in unremapped and "volume inspect" in unremapped


def test_the_restore_recipe_runs_the_canary_image_pinned_by_digest() -> None:
    """The canary's FROM image (GNU tar, tracked by Dependabot, in CI's mirror)."""
    import re
    repo = Path(__file__).parents[1]
    ref = re.search(r"^FROM (\S+)", (repo / "canary/Dockerfile").read_text(), re.M).group(1)
    assert re.fullmatch(r"[\w.:/-]+@sha256:[0-9a-f]{64}", ref)
    doc = (repo / "docs/on-server/OPERATIONS.md").read_text()
    recipe = doc[doc.index("To get an orphan's data back"):doc.index("For a\ndisk-space refusal")]
    remapped = next(b for b in recipe.split("```")[1::2] if "docker run" in b)
    images = re.findall(r"^\s+(\S+@sha256:\S+) \\$", remapped, re.M)
    assert images == [ref]


def test_orphan_archive_size_counts_toward_the_disk_need(tmp_path, monkeypatch) -> None:
    from boxmunge.userns import preflight_checks as checks
    inv = Inventory("overlay2", "", str(tmp_path), "29.0")  # no images to carry
    monkeypatch.setattr(ar, "archive_bytes", lambda i: 10**9)
    for free, refused in ((int(1.1 * 10**9) - 1, True), (int(1.1 * 10**9), False)):
        monkeypatch.setattr(checks.shutil, "disk_usage",
                            lambda p, free=free: SimpleNamespace(free=free))
        r = checks.Report()
        checks.disk(inv, r, tmp_path / "img", archive_dir=tmp_path / "orphans")
        assert bool(r.refusals) is refused, (free, r.refusals)
        if refused:
            assert "1.100 GB needed" in r.refusals[0] and "orphan archives" in r.refusals[0]


@pytest.mark.parametrize("answer, ok", [
    ((0, "tar (GNU tar) 1.35\nCopyright...", ""), True),
    ((1, "", "tar: unrecognized option '--version'\nBusyBox v1.37.0"), False),
    ((0, "bsdtar 3.7.2 - libarchive 3.7.2", ""), False),
    (FileNotFoundError(2, "No such file or directory: 'tar'"), False),
])
def test_orphans_are_refused_without_gnu_tar(monkeypatch, tmp_path, answer, ok) -> None:
    from boxmunge.userns import preflight_checks as checks
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if isinstance(answer, Exception):
            raise answer
        rc, out, err = answer
        return SimpleNamespace(returncode=rc, stdout=out, stderr=err)
    monkeypatch.setattr(ar.subprocess, "run", run)
    orphan = VolumeEntry(NAME, "local", {}, {}, str(tmp_path / "_data"), False, True, True)
    r = checks.Report()
    checks.volumes(Inventory("overlay2", "", str(tmp_path), "29.0", volumes=[orphan]), r,
                   forward=True)
    assert calls == [["tar", "--version"]]
    assert r.ok is ok, r.refusals
    if not ok:
        assert "install GNU tar (apt-get install tar)" in r.refusals[0]
    # No orphan to archive: tar is not asked.
    calls.clear()
    attached = VolumeEntry(NAME, "local", {}, {}, "/x", False, False, True)
    checks.volumes(Inventory("overlay2", "", str(tmp_path), "29.0", volumes=[attached]),
                   checks.Report(), forward=True)
    assert calls == []


def test_a_multi_line_tar_usage_is_quoted_by_its_first_line(monkeypatch) -> None:
    usage = "tar: unrecognized option '--version'\nBusyBox v1.36.1 multi-call binary.\n\nUsage: tar ...\n"
    monkeypatch.setattr(ar.subprocess, "run",
                        lambda cmd, **kw: SimpleNamespace(returncode=1, stdout="", stderr=usage))
    problem = ar.gnu_tar_problem()
    assert "unrecognized option '--version'" in problem and "Usage" not in problem
