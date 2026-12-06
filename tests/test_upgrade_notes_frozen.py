# SPDX-License-Identifier: Apache-2.0
"""A shipped release's notes directory is frozen: every note in it was in
the release's tag. With one file per note, a pull request branched before
X.Y.Z shipped can add upgrade-notes/X.Y.Z/<id>.json and merge after the tag
without a conflict; boxes would never be shown that note, since X.Y.Z's
signed upgrade-notes.json was built without it.

The repository check needs the release tags, so it runs in CI's integration
job (full history, BOXMUNGE_REQUIRE_INTEGRATION=1, where a missing tag
fails); a clone without the tags skips it and says why. A pull request that
adds a note touches upgrade-notes/, which that job never skips; one that
changes only releases.json may skip it, and the push to main runs it.
Editing a note that shipped (to set superseded_by) is fine: only new files
are refused."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from boxmunge.release_version import final
from tests.release_lint_helpers import REPO, lint

REQUIRE = os.environ.get("BOXMUNGE_REQUIRE_INTEGRATION") == "1"


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                          check=False)


def _tagged_files(repo: Path, tag: str, directory: str) -> set[str] | None:
    """The paths under `directory` at `tag`, or None without the tag."""
    if _git(repo, "rev-parse", "--verify", "-q", f"refs/tags/{tag}").returncode != 0:
        return None
    listed = _git(repo, "ls-tree", "-r", "--name-only", tag, "--", directory)
    if listed.returncode != 0:
        raise RuntimeError(f"git ls-tree {tag} {directory}: {listed.stderr.strip()}")
    return set(listed.stdout.splitlines())


def late_notes(repo: Path, shipped: set[str], preparing: str) -> tuple[list[str], list[str]]:
    """(files under a shipped release's directory that its tag lacks, the
    tags missing here). A release has shipped once releases.json lists it or
    its vX.Y.Z tag exists (releases.json may be updated after the tag).
    `preparing` is the release this checkout bumps to (pyproject's, perhaps
    a candidate X.Y.Z-rc.N): releases.json may list its X.Y.Z before the
    tag exists."""
    late: list[str] = []
    untagged: list[str] = []
    preparing_final = final(preparing)
    for d in sorted(p for p in (repo / "upgrade-notes").iterdir() if p.is_dir()):
        directory = f"upgrade-notes/{d.name}/"
        at_tag = _tagged_files(repo, f"v{d.name}", directory)
        if at_tag is None:
            if d.name in shipped and d.name != preparing_final:
                untagged.append(f"v{d.name}")
            continue
        late += [directory + f.name for f in sorted(d.iterdir())
                 if directory + f.name not in at_tag]
    return late, untagged


@pytest.mark.integration
def test_shipped_release_directories_are_frozen():
    shipped = {r["version"] for r in json.loads(lint.RELEASES_JSON.read_text())["releases"]}
    late, untagged = late_notes(REPO, shipped, lint.pyproject_release(REPO / "pyproject.toml"))
    assert not late, (
        f"notes added to a release after it shipped, so no box will be shown them: {late}. "
        f"Move each to the next release's directory (scripts/new-upgrade-note.py "
        f"--version X.Y.Z), renaming its id to that release")
    if untagged:
        message = f"release tags not in this clone ({', '.join(untagged)}); fetch them " \
                  f"(git fetch --tags) to check that shipped notes are frozen"
        if REQUIRE:
            pytest.fail(message)
        pytest.skip(message)


def _commit(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    done = _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", message)
    assert done.returncode == 0, done.stderr


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A repository where 0.12.2 shipped (tagged) with one note."""
    assert _git(tmp_path, "init", "-q").returncode == 0
    d = tmp_path / "upgrade-notes" / "0.12.2"
    d.mkdir(parents=True)
    (d / "release.json").write_text("{}")
    (d / "0.12.2-a.json").write_text("{}")
    _commit(tmp_path, "0.12.2")
    assert _git(tmp_path, "-c", "tag.gpgsign=false", "tag", "v0.12.2").returncode == 0
    return tmp_path


class TestLateNotes:
    def test_a_shipped_release_as_tagged_passes(self, repo):
        assert late_notes(repo, {"0.12.2"}, "0.12.3") == ([], [])

    def test_a_note_added_after_the_tag_is_late(self, repo):
        (repo / "upgrade-notes" / "0.12.2" / "0.12.2-b.json").write_text("{}")
        _commit(repo, "late note")
        assert late_notes(repo, {"0.12.2"}, "0.12.3") == (
            ["upgrade-notes/0.12.2/0.12.2-b.json"], [])

    def test_editing_a_shipped_note_is_not_late(self, repo):
        (repo / "upgrade-notes" / "0.12.2" / "0.12.2-a.json").write_text('{"x": 1}')
        assert late_notes(repo, {"0.12.2"}, "0.12.3") == ([], [])

    def test_releases_in_progress_are_not_checked(self, repo):
        (repo / "upgrade-notes" / "0.12.3").mkdir()
        (repo / "upgrade-notes" / "0.12.3" / "0.12.3-c.json").write_text("{}")
        assert late_notes(repo, {"0.12.2"}, "0.12.3") == ([], [])

    def test_a_missing_tag_is_reported_unless_it_is_the_release_being_prepared(self, repo):
        assert _git(repo, "tag", "-d", "v0.12.2").returncode == 0
        assert late_notes(repo, {"0.12.2"}, "0.12.3") == ([], ["v0.12.2"])
        assert late_notes(repo, {"0.12.2"}, "0.12.2") == ([], [])
        # A candidate of it: pyproject says 0.12.2rc1, the tag is v0.12.2-rc.1.
        assert late_notes(repo, {"0.12.2"}, "0.12.2-rc.1") == ([], [])

    def test_a_tagged_release_is_frozen_before_releases_json_lists_it(self, repo):
        (repo / "upgrade-notes" / "0.12.2" / "0.12.2-b.json").write_text("{}")
        assert late_notes(repo, set(), "0.12.3") == (
            ["upgrade-notes/0.12.2/0.12.2-b.json"], [])
