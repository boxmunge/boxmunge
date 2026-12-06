# SPDX-License-Identifier: Apache-2.0
"""A git project's target: the manifest path, its record, and the checks of
a commit's files (git_target), against real local repositories."""
from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from boxmunge import git_slot
from boxmunge.git_slot import GitRefError
from boxmunge.git_target import (
    DEFAULT_MANIFEST, STATE_KEY, GitTarget, manifest_at, parse_manifest_path,
    record_target, recorded_target, require_target_files, show_target_blob, target_linked_by,
)
from boxmunge.manifest import ManifestError
from boxmunge.state import StateError
from tests.git_helpers import git

NESTED = "deploy/uat/manifest.yml"
MANIFEST = "project: myapp\nsource: git\n"
COMPOSE = "services: {}\n"


# -- the path ---------------------------------------------------------------

VALID = [
    "manifest.yml",
    NESTED,
    "deploy_1/x-y/manifest.yml",
    ".boxmunge/manifest.yml",
    "a/b/c/d/e/f/g/manifest.yml",            # 8 components
    "a" * 242 + "/manifest.yml",             # 255 bytes
]


@pytest.mark.parametrize("raw", VALID)
def test_a_valid_path_is_kept_exactly(raw) -> None:
    assert parse_manifest_path(raw).manifest == raw


BAD = [
    ("", "is empty"),
    ("/deploy/manifest.yml", "is absolute"),
    ("/manifest.yml", "is absolute"),
    ("deploy/../manifest.yml", "'..' component"),
    ("../manifest.yml", "'..' component"),
    ("./manifest.yml", "'.' component"),
    ("deploy/./manifest.yml", "'.' component"),
    ("deploy//manifest.yml", "empty component"),
    ("deploy/uat/", "empty component"),
    ("deploy/uat/manifest.yml/", "empty component"),
    ("deploy./manifest.yml", "ends with '.'"),
    ("deploy.../manifest.yml", "ends with '.'"),
    ("manifest.yml.", "ends with '.'"),
    ("Manifest.yml", "does not end in /manifest.yml"),
    ("deploy/uat/MANIFEST.YML", "does not end in /manifest.yml"),
    ("deploy/uat/manifest.yaml", "does not end in /manifest.yml"),
    ("deploy/uat/compose.yml", "does not end in /manifest.yml"),
    ("deploy/uat", "does not end in /manifest.yml"),
    ("deploy\\uat\\manifest.yml", "other than ASCII letters"),
    ("deploy/uat\x00/manifest.yml", "other than ASCII letters"),
    ("manifest.yml\x00", "other than ASCII letters"),
    ("deploy/u at/manifest.yml", "other than ASCII letters"),
    ("deploy/uat\n/manifest.yml", "other than ASCII letters"),
    ("deploy/*/manifest.yml", "other than ASCII letters"),
    ("deploy/[u]at/manifest.yml", "other than ASCII letters"),
    (":(icase)deploy/manifest.yml", "other than ASCII letters"),
    ("deploy/~uat/manifest.yml", "other than ASCII letters"),
    ("dеploy/manifest.yml", "not ASCII"),             # Cyrillic e
    ("deploy／uat/manifest.yml", "not ASCII"),         # fullwidth solidus
    ("deploy/uat/ｍanifest.yml", "not ASCII"),         # fullwidth m
    ("deploy/uat/manifeſt.yml", "not ASCII"),         # long s, folds to s
    ("deploy/uat/manifest․yml", "not ASCII"),         # one dot leader
    ("café/manifest.yml", "not ASCII"),              # combining accent
    ("-x/manifest.yml", "starts with '-'"),
    ("--upload-pack=x/manifest.yml", "other than ASCII letters"),
    (".git/manifest.yml", ".git directory"),
    (".GIT/manifest.yml", ".git directory"),
    ("deploy/.Git/manifest.yml", ".git directory"),
    (".git./manifest.yml", "ends with '.'"),
    ("boxmunge-scripts/manifest.yml", "boxmunge-scripts component"),
    ("a/b/c/d/e/f/g/h/manifest.yml", "more than 8 components"),
    ("a" * 243 + "/manifest.yml", "longer than 255 bytes"),
]


@pytest.mark.parametrize(("raw", "reason"), BAD)
def test_a_bad_path_is_refused_with_its_reason(raw, reason) -> None:
    with pytest.raises(ValueError, match="manifest path") as caught:
        parse_manifest_path(raw)
    assert reason in str(caught.value)


@pytest.mark.parametrize("raw", [None, 5, b"manifest.yml", ["manifest.yml"]])
def test_a_path_that_is_not_a_string_is_refused(raw) -> None:
    with pytest.raises(ValueError, match="is not a string"):
        GitTarget(raw)  # type: ignore[arg-type]


def test_a_refusal_never_prints_a_raw_control_character() -> None:
    with pytest.raises(ValueError) as caught:
        parse_manifest_path("deploy\x00\x1b[2J/manifest.yml")
    assert "\x00" not in str(caught.value) and "\x1b" not in str(caught.value)


def test_the_default_target_names_the_top_level_files() -> None:
    target = GitTarget()
    assert target.manifest == DEFAULT_MANIFEST and target.is_default
    assert target.dir == "" and target.parts == ("manifest.yml",)
    assert target.repo_rel("compose.yml") == "compose.yml"
    assert target.link_text("compose.yml") == "repo/compose.yml"
    assert target.control_entries() == ("repo/manifest.yml", "repo/compose.yml",
                                         "repo/boxmunge-scripts")


def test_a_nested_target_names_its_directorys_files() -> None:
    target = parse_manifest_path(NESTED)
    assert not target.is_default
    assert target.dir == "deploy/uat" and target.parts == ("deploy", "uat", "manifest.yml")
    assert target.repo_rel("compose.yml") == "deploy/uat/compose.yml"
    assert target.link_text("manifest.yml") == "repo/deploy/uat/manifest.yml"
    assert target.control_entries() == ("repo/deploy/uat/manifest.yml",
                                         "repo/deploy/uat/compose.yml",
                                         "repo/deploy/uat/boxmunge-scripts")


@pytest.mark.parametrize("text, manifest", [
    ("repo/compose.yml", "manifest.yml"),
    ("repo/deploy/uat/compose.yml", NESTED),
])
def test_a_targets_own_link_text_names_it(text, manifest) -> None:
    target = target_linked_by(text, "compose.yml")
    assert target == GitTarget(manifest) and target.link_text("compose.yml") == text


@pytest.mark.parametrize("text", [
    "compose.yml", "/repo/compose.yml", "repo//compose.yml", "repo/deploy/../compose.yml",
    "repo/deploy/uat/xcompose.yml", "repo/boxmunge-scripts/compose.yml",
    "repo/.git/compose.yml", "repo/deploy/uat/manifest.yml", "../repo/compose.yml",
])
def test_any_other_link_text_names_no_target(text) -> None:
    assert target_linked_by(text, "compose.yml") is None


# -- the record -------------------------------------------------------------

def _state(paths, project: str = "myapp") -> Path:
    path = paths.project_deploy_state(project)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def test_no_record_is_the_default(paths) -> None:
    assert recorded_target(paths, "myapp") == GitTarget()
    _state(paths).write_text(json.dumps({"project_id": "X"}))
    assert recorded_target(paths, "myapp") == GitTarget()


def test_the_default_is_never_written(paths) -> None:
    record_target(paths, "myapp", GitTarget())
    assert not os.path.lexists(paths.project_deploy_state("myapp"))
    _state(paths).write_text(json.dumps({"project_id": "X"}))
    record_target(paths, "myapp", GitTarget())
    assert json.loads(paths.project_deploy_state("myapp").read_text()) == {"project_id": "X"}


def test_a_nested_target_is_recorded_beside_the_other_keys(paths) -> None:
    _state(paths).write_text(json.dumps({"project_id": "X", "history": []}))
    record_target(paths, "myapp", parse_manifest_path(NESTED))
    state = json.loads(paths.project_deploy_state("myapp").read_text())
    assert state == {"project_id": "X", "history": [], STATE_KEY: NESTED}
    assert recorded_target(paths, "myapp") == GitTarget(NESTED)
    record_target(paths, "myapp", GitTarget())   # back to the default: the key goes
    assert STATE_KEY not in json.loads(paths.project_deploy_state("myapp").read_text())


def test_a_deploy_record_keeps_the_target(paths) -> None:
    from boxmunge.state import read_state, write_state
    record_target(paths, "myapp", parse_manifest_path(NESTED))
    path = paths.project_deploy_state("myapp")
    state = read_state(path)
    state["current_ref"] = "a" * 40
    write_state(path, state)
    assert recorded_target(paths, "myapp").manifest == NESTED


@pytest.mark.parametrize("value", ["../manifest.yml", "/etc/manifest.yml", "", None, 5,
                                   "deploy/uat/compose.yml", "dеploy/manifest.yml",
                                   ["manifest.yml"]])
def test_a_bad_recorded_value_is_an_error_naming_the_file(paths, value) -> None:
    _state(paths).write_text(json.dumps({STATE_KEY: value}))
    with pytest.raises(StateError) as caught:
        recorded_target(paths, "myapp")
    message = str(caught.value)
    assert str(paths.project_deploy_state("myapp")) in message and STATE_KEY in message


def test_an_unreadable_record_is_an_error_not_the_default(paths) -> None:
    _state(paths).write_text("{not json")
    with pytest.raises(StateError):
        recorded_target(paths, "myapp")


# -- the commit's files -----------------------------------------------------

def _repo(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    repo = tmp_path / "repo"
    git("init", "-q", str(repo), cwd=tmp_path)
    return repo


def _commit(repo: Path, files: dict[str, str] | None = None,
            links: dict[str, str] | None = None) -> str:
    for rel, text in (files or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    for rel, target in (links or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, repo / rel)
    git("add", "-A", cwd=repo)
    git("commit", "-q", "--allow-empty", "-m", "c", cwd=repo)
    return git("rev-parse", "HEAD", cwd=repo)


def _nested(tmp_path: Path, **extra: str) -> tuple[Path, str]:
    repo = _repo(tmp_path)
    return repo, _commit(repo, {"deploy/uat/manifest.yml": MANIFEST,
                                "deploy/uat/compose.yml": COMPOSE, **extra})


def _gitlink(repo: Path, rel: str) -> str:
    """A commit with a submodule entry (mode 160000) at `rel`."""
    head = _commit(repo, {"seed": "x"})
    git("update-index", "--add", "--cacheinfo", f"160000,{head},{rel}", cwd=repo)
    git("commit", "-q", "-m", "gitlink", cwd=repo)
    return git("rev-parse", "HEAD", cwd=repo)


TARGET = GitTarget(NESTED)


def test_a_nested_layout_passes(tmp_path) -> None:
    repo, sha = _nested(tmp_path)
    require_target_files(repo, sha, TARGET, "main")
    repo2, sha2 = _nested(tmp_path / "b", **{"deploy/uat/boxmunge-scripts/smoke.sh": "true\n"})
    require_target_files(repo2, sha2, TARGET, "main")


@pytest.mark.parametrize(("links", "files", "named"), [
    ({"deploy": "real"}, {"real/uat/manifest.yml": MANIFEST, "real/uat/compose.yml": COMPOSE},
     "deploy"),
    ({"deploy/uat": "../real"}, {"real/manifest.yml": MANIFEST, "real/compose.yml": COMPOSE},
     "deploy/uat"),
    ({"deploy/uat/manifest.yml": "real.yml"},
     {"deploy/uat/real.yml": MANIFEST, "deploy/uat/compose.yml": COMPOSE},
     "deploy/uat/manifest.yml"),
    ({"deploy/uat/compose.yml": "../../compose.yml"},
     {"deploy/uat/manifest.yml": MANIFEST, "compose.yml": COMPOSE},
     "deploy/uat/compose.yml"),
    ({"deploy/uat/boxmunge-scripts": "../../s"},
     {"deploy/uat/manifest.yml": MANIFEST, "deploy/uat/compose.yml": COMPOSE, "s/x": "y"},
     "deploy/uat/boxmunge-scripts"),
])
def test_a_link_at_any_component_is_refused_naming_it(tmp_path, links, files, named) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, files, links)
    with pytest.raises(GitRefError) as caught:
        require_target_files(repo, sha, TARGET, "main")
    assert str(caught.value).startswith(f"{named} at {sha} (main) is a symbolic link")


@pytest.mark.parametrize("rel", ["deploy", "deploy/uat", "deploy/uat/manifest.yml",
                                 "deploy/uat/compose.yml"])
def test_a_submodule_at_any_component_is_refused(tmp_path, rel) -> None:
    repo = _repo(tmp_path)
    files = {"deploy/uat/manifest.yml": MANIFEST, "deploy/uat/compose.yml": COMPOSE}
    _commit(repo, {k: v for k, v in files.items() if not k.startswith(rel)})
    sha = _gitlink(repo, rel)
    with pytest.raises(GitRefError) as caught:
        require_target_files(repo, sha, TARGET, "main")
    assert str(caught.value).startswith(f"{rel} at {sha} (main) is a submodule")


def test_a_file_where_a_directory_belongs_is_refused(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"deploy": "not a directory\n"})
    with pytest.raises(GitRefError, match=r"^deploy at .* is not a directory \(mode 100644\)"):
        require_target_files(repo, sha, TARGET, "main")


def test_a_directory_where_the_manifest_belongs_is_refused(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"deploy/uat/manifest.yml/x": "y", "deploy/uat/compose.yml": COMPOSE})
    with pytest.raises(GitRefError, match=r"manifest.yml at .* is not a regular file "
                                          r"\(mode 040000\)"):
        require_target_files(repo, sha, TARGET, "main")


def test_scripts_that_are_a_file_are_refused(tmp_path) -> None:
    repo, sha = _nested(tmp_path, **{"deploy/uat/boxmunge-scripts": "x\n"})
    with pytest.raises(GitRefError, match="boxmunge-scripts at .* is not a directory"):
        require_target_files(repo, sha, TARGET, "main")


@pytest.mark.parametrize(("files", "named"), [
    ({"deploy/uat/compose.yml": COMPOSE}, "deploy/uat/manifest.yml"),
    ({"deploy/uat/manifest.yml": MANIFEST}, "deploy/uat/compose.yml"),
    ({"deploy/prod/manifest.yml": MANIFEST}, "deploy/uat"),
    ({"other": "x"}, "deploy"),
    # Another case is another path, whatever the repository's core.ignorecase.
    ({"Deploy/uat/manifest.yml": MANIFEST, "Deploy/uat/compose.yml": COMPOSE}, "deploy"),
    ({"deploy/UAT/manifest.yml": MANIFEST, "deploy/UAT/compose.yml": COMPOSE}, "deploy/uat"),
])
def test_a_missing_entry_names_it_the_commit_and_the_ref(tmp_path, files, named) -> None:
    repo = _repo(tmp_path)
    git("config", "core.ignorecase", "true", cwd=repo)
    sha = _commit(repo, files)
    with pytest.raises(GitRefError) as caught:
        require_target_files(repo, sha, TARGET, "main")
    assert str(caught.value) == (
        f"{named} is not in commit {sha} (main). This project reads its manifest from "
        f"{NESTED} (recorded at registration): deploy or stage a commit that has it")


def test_without_a_ref_only_the_commit_is_named(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"x": "y"})
    with pytest.raises(GitRefError, match=f"^deploy is not in commit {sha}\\. This"):
        require_target_files(repo, sha, TARGET)


# The default target keeps its check exactly, messages included.

def test_default_link_message_is_unchanged(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"manifest.yml": MANIFEST, "real.yml": COMPOSE},
                  {"compose.yml": "real.yml"})
    with pytest.raises(GitRefError) as caught:
        require_target_files(repo, sha, GitTarget(), "main")
    assert str(caught.value) == (
        f"compose.yml at {sha} is a symbolic link. boxmunge reads a git project's "
        f"compose.yml without following links: commit the file itself at the top of the "
        f"repository (not a link to it), then deploy or stage that commit")


def test_default_mode_message_is_unchanged(tmp_path) -> None:
    repo = _repo(tmp_path)
    _commit(repo, {"compose.yml": COMPOSE})
    sha = _gitlink(repo, "manifest.yml")
    with pytest.raises(GitRefError) as caught:
        require_target_files(repo, sha, GitTarget())
    assert str(caught.value).startswith(
        f"manifest.yml at {sha} is not a regular file (mode 160000). boxmunge reads")


def test_default_leaves_missing_files_and_scripts_to_later_checks(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"x": "y"}, {"boxmunge-scripts": "elsewhere"})
    require_target_files(repo, sha, GitTarget(), "main")


@pytest.mark.parametrize("sha", ["abcdef12", "HEAD", "main", "--output=/tmp/x"])
def test_anything_but_a_full_sha_is_refused_before_git_runs(tmp_path, sha) -> None:
    with patch.object(git_slot, "_git") as run:
        for target in (GitTarget(), TARGET):
            with pytest.raises(GitRefError, match="full SHA"):
                require_target_files(tmp_path, sha, target)
        with pytest.raises(GitRefError, match="full SHA"):
            show_target_blob(tmp_path, sha, NESTED)
    run.assert_not_called()


# -- reading a file from the commit -------------------------------------------

def test_a_nested_manifest_is_read_from_the_commit_not_the_work_tree(tmp_path) -> None:
    repo, sha = _nested(tmp_path)
    (repo / NESTED).write_text("project: edited\n")
    assert show_target_blob(repo, sha, NESTED) == MANIFEST


def test_manifest_at_reads_the_targets_manifest(tmp_path) -> None:
    repo, sha = _nested(tmp_path)
    _commit(repo, {"manifest.yml": "project: top\nsource: git\n"})
    assert manifest_at(repo, sha, TARGET)["project"] == "myapp"


@pytest.mark.parametrize(("links", "files", "named"), [
    ({"deploy": "real"}, {"real/uat/manifest.yml": MANIFEST}, "deploy"),
    ({"deploy/uat/manifest.yml": "../../x.yml"}, {"x.yml": MANIFEST}, NESTED),
])
def test_manifest_at_refuses_a_link_at_any_component(tmp_path, links, files, named) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, files, links)
    with pytest.raises(ManifestError, match=f"{named} at {sha} is a symbolic link"):
        manifest_at(repo, sha, TARGET)


def test_manifest_at_names_a_missing_manifest(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {"manifest.yml": MANIFEST})
    with pytest.raises(ManifestError, match=f"deploy is not in commit {sha}"):
        manifest_at(repo, sha, TARGET)


def _spied(seen: list[list[str]]):
    """Both of git_slot's runners, recording each call's arguments."""
    from contextlib import ExitStack
    stack = ExitStack()
    for name in ("_git", "_git_bytes"):
        real = getattr(git_slot, name)

        def spy(args, cwd, _real=real, **kw):
            seen.append(args)
            return _real(args, cwd, **kw)

        stack.enter_context(patch.object(git_slot, name, side_effect=spy))
    return stack


def test_a_blob_past_the_cap_is_refused_before_it_is_read(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {NESTED: "x" * (1024 * 1024 + 1)})
    seen: list[list[str]] = []
    with _spied(seen), \
            pytest.raises(GitRefError, match="1048577 bytes, over the 1048576-byte limit"):
        show_target_blob(repo, sha, NESTED)
    assert "cat-file" not in [args[0] for args in seen]
    with pytest.raises(ManifestError, match="over the 1048576-byte limit"):
        manifest_at(repo, sha, TARGET)


def test_a_blob_larger_than_listed_is_stopped_at_the_cap(tmp_path) -> None:
    """The read is bounded on its own: a listing that understates the size
    (a replace ref, say) cannot make boxmunge hold more than the cap."""
    from boxmunge import git_target
    repo = _repo(tmp_path)
    sha = _commit(repo, {NESTED: "x" * (1024 * 1024 + 1)})
    real = git_target._tree_entries

    def understated(*args):
        return {name: git_target._Entry(e.mode, e.kind, e.oid, 10 if e.size else e.size)
                for name, e in real(*args).items()}

    with patch.object(git_target, "_tree_entries", side_effect=understated), \
            pytest.raises(GitRefError, match="wrote more than 1048576 bytes; it was stopped"):
        show_target_blob(repo, sha, NESTED)


def _listing(stdout: str):
    import subprocess
    return patch.object(git_slot, "_git", return_value=subprocess.CompletedProcess(
        [], 0, stdout, ""))


def test_a_name_listed_twice_is_refused(tmp_path) -> None:
    oid = "a" * 40
    tree = f"040000 tree {oid}       -\tdeploy\0"
    blob = f"100644 blob {oid}      12\tdeploy\0"
    with _listing(tree + blob), pytest.raises(GitRefError, match="deploy is listed twice"):
        require_target_files(tmp_path, "b" * 40, TARGET, "main")


@pytest.mark.parametrize("line", ["garbage", "100644 blob x 12\tdeploy",
                                  "100644 blob 12\tdeploy", f"100644 blob {'a' * 40} 12 deploy",
                                  f"100644 blob {'a' * 40} 12 extra\tdeploy"])
def test_a_listing_boxmunge_cannot_read_is_a_git_ref_error(tmp_path, line) -> None:
    with _listing(line + "\0"), pytest.raises(GitRefError, match="cannot read"):
        require_target_files(tmp_path, "b" * 40, TARGET, "main")


def test_a_blob_at_the_cap_is_read(tmp_path) -> None:
    repo = _repo(tmp_path)
    sha = _commit(repo, {NESTED: "x" * 100})
    assert len(show_target_blob(repo, sha, NESTED, limit=100)) == 100
    with pytest.raises(GitRefError, match="over the 99-byte limit"):
        show_target_blob(repo, sha, NESTED, limit=99)


@pytest.mark.parametrize("rel", ["../x", "/etc/passwd", "a//b", "a\x00b", "-x", "x:y",
                                 ".git/config", "a/./b", "dеploy/x"])
def test_a_hostile_path_is_refused_before_git_runs(tmp_path, rel) -> None:
    with patch.object(git_slot, "_git") as run, patch.object(git_slot, "_git_bytes") as read, \
            pytest.raises(GitRefError, match="refusing"):
        show_target_blob(tmp_path, "a" * 40, rel)
    run.assert_not_called()
    read.assert_not_called()


def test_every_git_call_ends_options_before_the_commit_or_object(tmp_path) -> None:
    repo, sha = _nested(tmp_path)
    seen: list[list[str]] = []
    with _spied(seen):
        require_target_files(repo, sha, TARGET, "main")
        require_target_files(repo, sha, GitTarget(), "main")
        show_target_blob(repo, sha, NESTED)
    assert [args[0] for args in seen] == ["ls-tree", "ls-tree", "ls-tree", "cat-file"]
    for args in seen:
        after = args[args.index("--end-of-options") + 1]
        assert len(after) == 40 and all(c in "0123456789abcdef" for c in after)
