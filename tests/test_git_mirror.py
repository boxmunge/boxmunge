# SPDX-License-Identifier: Apache-2.0
"""Real local Git source lifecycle, without network, push, Docker or hooks."""
import os
import shutil
import subprocess

import pytest

from boxmunge import git_mirror, git_slot
from boxmunge.git_target import GitTarget


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
        "-c", "init.defaultBranch=main", *args], cwd=repo, check=True,
        text=True, capture_output=True).stdout.strip()


def commit(repo, version, *, nested=False):
    root = repo / "deploy" / "production" if nested else repo
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.yml").write_text("project: myapp\nsource: git\nrepo: https://example.com/myapp.git\nservices: {}\n")
    (root / "compose.yml").write_text("services:\n  web:\n    image: example/web:latest\n")
    (root / "VERSION").write_text(version)
    git(repo, "add", "--", str(root / "manifest.yml"), str(root / "compose.yml"), str(root / "VERSION"))
    git(repo, "commit", "-q", "-m", f"Release {version}")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def source(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


@pytest.mark.parametrize("nested", [False, True])
def test_real_mirror_resolve_two_releases_and_kept_tree_after_gc(source, tmp_path, nested):
    first_sha = commit(source, "one", nested=nested)
    mirror = tmp_path / "mirror.git"
    git_mirror.create_mirror(str(source), mirror)
    assert git(mirror, "rev-parse", "--is-bare-repository") == "true"
    assert git_mirror.resolve(mirror, "main") == first_sha
    first = tmp_path / "first"
    first.mkdir()
    target = GitTarget("deploy/production/manifest.yml") if nested else GitTarget()
    record = git_mirror.materialise(mirror, first_sha, first, target=target)
    assert record.sha == first_sha and record.manifest == target.manifest
    assert git(first / "repo", "rev-parse", "HEAD") == first_sha
    assert not (first / "repo/.git/objects/info/alternates").exists()
    second_sha = commit(source, "two", nested=nested)
    git_mirror.fetch(mirror)
    assert git_mirror.resolve(mirror, "main") == second_sha
    second = tmp_path / "second"
    second.mkdir()
    git_mirror.materialise(mirror, second_sha, second, target=target)
    assert git(first / "repo", "rev-parse", "HEAD") == first_sha
    assert (first / "repo" / target.repo_rel("VERSION")).read_text() == "one"
    assert (second / "repo" / target.repo_rel("VERSION")).read_text() == "two"
    # No object is shared by inode; deleting/GCing the mirror cannot corrupt a release.
    for obj in (mirror / "objects").glob("??/*"):
        clone = first / "repo/.git/objects" / obj.relative_to(mirror / "objects")
        if clone.exists():
            assert (obj.stat().st_dev, obj.stat().st_ino) != (clone.stat().st_dev, clone.stat().st_ino)
    shutil.rmtree(mirror)
    assert git(first / "repo", "show", "HEAD:manifest.yml" if not nested else "HEAD:deploy/production/manifest.yml")
    assert git(second / "repo", "rev-parse", "HEAD") == second_sha


def test_ambiguous_branch_tag_and_mutable_materialization_are_refused(source, tmp_path):
    sha = commit(source, "one")
    git(source, "tag", "main")
    mirror = tmp_path / "mirror.git"
    git_mirror.create_mirror(str(source), mirror)
    with pytest.raises(git_slot.GitRefError, match="both a branch and a tag"):
        git_mirror.resolve(mirror, "main")
    assert git_mirror.resolve(mirror, sha) == sha
    for ref in ("main", "HEAD", sha[:8], "--upload-pack=evil"):
        release = tmp_path / "release"
        release.mkdir(exist_ok=True)
        with pytest.raises(git_slot.GitRefError):
            git_mirror.materialise(mirror, ref, release)


def test_existing_destinations_and_non_bare_sources_are_refused(source, tmp_path):
    sha = commit(source, "one")
    with pytest.raises(git_slot.GitRefError, match="not a readable bare"):
        git_mirror.resolve(source, "main")
    mirror = tmp_path / "mirror.git"
    git_mirror.create_mirror(str(source), mirror)
    with pytest.raises(git_slot.GitRefError, match="already exists"):
        git_mirror.create_mirror(str(source), mirror)
    release = tmp_path / "release"
    release.mkdir()
    (release / "keep").write_text("operator file")
    with pytest.raises(git_slot.GitRefError, match="not empty"):
        git_mirror.materialise(mirror, sha, release)
    assert (release / "keep").read_text() == "operator file"


def test_mirror_materialization_never_executes_remote_hooks_or_filters(source, tmp_path):
    commit(source, "one")
    marker = tmp_path / "hook-ran"
    scripts = source / "boxmunge-scripts"
    scripts.mkdir()
    (scripts / "prepare.sh").write_text(f"#!/bin/sh\ntouch {marker}\n")
    (source / "manifest.yml").write_text("project: myapp\nsource: git\nrepo: https://example.com/myapp.git\nservices: {}\ndeploy:\n  pre_deploy: boxmunge-scripts/prepare.sh\n")
    (source / ".git/hooks/post-checkout").write_text(f"#!/bin/sh\ntouch {marker}\n")
    os.chmod(source / ".git/hooks/post-checkout", 0o755)
    git(source, "add", "--", "manifest.yml", "boxmunge-scripts")
    git(source, "commit", "-q", "-m", "Add a hook declaration")
    sha = git(source, "rev-parse", "HEAD")
    mirror = tmp_path / "mirror.git"
    git_mirror.create_mirror(str(source), mirror)
    release = tmp_path / "release"
    release.mkdir()
    git_mirror.materialise(mirror, sha, release)
    assert not marker.exists()
    assert (release / "boxmunge-scripts/prepare.sh").is_file()
    (source / ".gitattributes").write_text("* filter=untrusted\n")
    git(source, "add", "--", ".gitattributes")
    git(source, "commit", "-q", "-m", "Require a filter")
    bad_sha = git(source, "rev-parse", "HEAD")
    git_mirror.fetch(mirror)
    refused = tmp_path / "refused"
    refused.mkdir()
    with pytest.raises(git_slot.GitRefError, match="filter"):
        git_mirror.materialise(mirror, bad_sha, refused)
    assert not marker.exists()


@pytest.mark.parametrize("control", [True, False])
def test_control_or_escaping_symlink_is_refused(source, tmp_path, control):
    commit(source, "one")
    external = tmp_path / "outside"
    external.write_text("outside data")
    link = source / ("compose.yml" if control else "escape")
    if link.exists():
        link.unlink()
    link.symlink_to(external)
    git(source, "add", "--", link.name)
    git(source, "commit", "-q", "-m", "Add a forbidden link")
    mirror = tmp_path / "mirror.git"
    git_mirror.create_mirror(str(source), mirror)
    release = tmp_path / "release"
    release.mkdir()
    with pytest.raises(git_slot.GitRefError):
        git_mirror.materialise(mirror, git_mirror.resolve(mirror, "main"), release)
    assert external.read_text() == "outside data"


def test_clone_failure_diagnostics_do_not_echo_remote_secret(source, tmp_path, monkeypatch):
    sha = commit(source, "one")
    def failed(*args, **kwargs):
        return subprocess.CompletedProcess([], 128, "", "https://user:private-secret@example.com/source")
    monkeypatch.setattr(git_slot, "_git", failed)
    with pytest.raises(git_slot.GitRefError) as caught:
        git_slot.clone_commit(source, sha, tmp_path / "failed-clone")
    assert "private-secret" not in str(caught.value)
    assert "git exited 128" in str(caught.value) and "fsck" in str(caught.value)
