# SPDX-License-Identifier: Apache-2.0
"""Release candidates (vX.Y.Z-rc.N) end to end: release-lint builds and
verifies one as a GitHub pre-release, its signed notes stand in for X.Y.Z,
the shim accepts its signature only from this repository's release workflow
on such a tag, and nothing discovers one or installs one unasked."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from boxmunge.release_selection import parse_github_releases
from boxmunge.upgrade_discovery import discover_update
from boxmunge.upgrade_guide import compose_guide
from boxmunge.upgrade_notes import NotesError, ReleaseInfo, parse_notes, select
from tests.release_lint_helpers import REPO, SCRIPT, lint, write_notes, write_tree
from tests.test_upgrade_discovery import _endpoint, _gh_release, _github, _offer, _setup

BASH = shutil.which("bash")
SHIM_D = REPO / "scripts" / "boxmunge-upgrade.d"
WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
ENTRY = {"id": "0.12.0-x", "scope": "box", "when": "before", "kind": "required",
         "title": "t", "change": "c", "verify": "v", "files": [], "superseded_by": None,
         "refs": []}


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          capture_output=True, text=True, check=False)


def _pending(files: dict, version: str = "0.12.0", cls: str = "breakfix",
             breaking: bool = True) -> None:
    files["pending"].write_text(json.dumps({"version": version, "class": cls,
                                            "breaking": breaking}))


def _tree(tmp_path: Path, pyproject: str = "0.12.0rc1", cls: str = "breakfix",
          breaking: bool = True, *, shipped: bool = False) -> dict:
    """0.11.11 released; 0.12.0 pending (its candidates' tree), or, with
    shipped, listed in releases.json (the release's own tree)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    releases = [("0.11.11", "breakfix"), *([("0.12.0", cls, breaking)] if shipped else [])]
    files = write_tree(tmp_path, "0.12.0", releases)
    if not shipped:
        _pending(files, cls=cls, breaking=breaking)
    files["pyproject"].write_text(f'[project]\nname = "boxmunge-server"\nversion = "{pyproject}"\n')
    write_notes(files["notes"], "0.12.0", {"version": "0.12.0", "no_project_action": False,
                                           "entries": [ENTRY]})
    write_notes(files["notes"], "0.11.11")
    return files


def _plan(files: dict, tag: str = "v0.12.0-rc.1"):
    return lint.plan_release(tag, files["releases"], files["pyproject"],
                              files["pending"])


class TestPlan:
    def test_a_candidate_takes_its_release_entry_and_is_a_prerelease(self, tmp_path):
        plan = _plan(_tree(tmp_path, cls="breakfix", breaking=False))
        assert (plan.version, plan.release_class, plan.breaking, plan.prerelease) == (
            "0.12.0-rc.1", "breakfix", False, True)
        assert plan.title == "v0.12.0-rc.1 [breakfix]"
        assert plan.notes.startswith("Release candidate 0.12.0-rc.1 for 0.12.0")
        assert "applies it automatically" not in plan.notes
        lint.verify_release(plan.title, plan.notes, "breakfix", False)

    def test_a_breaking_candidate_carries_the_breaking_marker(self, tmp_path):
        plan = _plan(_tree(tmp_path))
        assert plan.title == "v0.12.0-rc.1 [breakfix] [breaking]"
        assert "(a breaking release)" in plan.notes
        lint.verify_release(plan.title, plan.notes, "breakfix", True)

    def test_a_release_is_not_a_prerelease(self, tmp_path):
        plan = _plan(_tree(tmp_path, pyproject="0.12.0", shipped=True), "v0.12.0")
        assert plan.prerelease is False

    def test_a_candidate_needs_its_release_pending(self, tmp_path):
        files = _tree(tmp_path)
        files["pending"].unlink()
        with pytest.raises(lint.ReleaseLintError, match="needs .*pending-release.json naming 0.12.0"):
            _plan(files)
        _pending(files, version="0.13.0")
        with pytest.raises(lint.ReleaseLintError, match="naming 0.12.0"):
            _plan(files)

    def test_a_candidate_of_a_listed_release_is_refused(self, tmp_path):
        """Listed means shipped (or offered by the next service redeploy)."""
        files = _tree(tmp_path, shipped=True)
        _pending(files)
        with pytest.raises(lint.ReleaseLintError, match="already listed"):
            _plan(files)

    def test_a_release_still_pending_is_refused(self, tmp_path):
        files = _tree(tmp_path, pyproject="0.12.0", shipped=True)
        _pending(files)
        with pytest.raises(lint.ReleaseLintError, match="still names 0.12.0"):
            _plan(files, "v0.12.0")
        files["pending"].unlink()
        with pytest.raises(lint.ReleaseLintError, match="0.12.0 is not listed"):
            _plan(_tree(tmp_path / "unlisted", pyproject="0.12.0"), "v0.12.0")

    def test_another_pending_release_does_not_block_a_release(self, tmp_path):
        files = _tree(tmp_path, pyproject="0.12.0", shipped=True)
        _pending(files, version="0.13.0")
        assert _plan(files, "v0.12.0").version == "0.12.0"

    @pytest.mark.parametrize("pending", [
        [], {"version": "0.12.0"}, {"version": "0.12.0-rc.1", "class": "feature", "breaking": True},
        {"version": "0.12.0", "class": "urgent", "breaking": True},
        {"version": "0.12.0", "class": "feature", "breaking": "yes"},
        {"version": "0.12.0", "class": "feature", "breaking": True, "url": "x"}])
    def test_a_malformed_pending_file_is_refused(self, tmp_path, pending):
        files = _tree(tmp_path)
        files["pending"].write_text(json.dumps(pending))
        with pytest.raises(lint.ReleaseLintError, match="pending-release.json"):
            _plan(files)

    def test_the_service_image_never_ships_the_pending_file(self):
        dockerfile = (REPO / "services" / "version-check" / "Dockerfile").read_text()
        assert "pending" not in dockerfile
        assert lint.PENDING_JSON.parent == REPO  # outside the service's build context

    @pytest.mark.parametrize("pyproject,tag", [
        ("0.12.0rc1", "v0.12.0"), ("0.12.0", "v0.12.0-rc.1"), ("0.12.0rc2", "v0.12.0-rc.1"),
        ("0.12.0rc1", "v0.12.0-rc.2")])
    def test_the_tag_must_match_pyproject(self, tmp_path, pyproject, tag):
        with pytest.raises(lint.ReleaseLintError, match="does not match pyproject"):
            _plan(_tree(tmp_path, pyproject=pyproject), tag)

    @pytest.mark.parametrize("pyproject", ["0.12.0-rc.1", "0.12.0.rc1", "0.12.0c1"])
    def test_pyproject_must_be_canonical_pep440(self, tmp_path, pyproject):
        with pytest.raises(lint.ReleaseLintError, match="pyproject.toml version"):
            _plan(_tree(tmp_path, pyproject=pyproject))

    def test_a_breaking_candidate_of_a_patch_release_fails(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.0", "feature")])
        _pending(files, version="0.12.1")
        files["pyproject"].write_text('[project]\nname = "b"\nversion = "0.12.1rc1"\n')
        with pytest.raises(lint.ReleaseLintError, match="minor"):
            _plan(files, "v0.12.1-rc.1")

    def test_check_writes_the_prerelease_output(self, tmp_path):
        files, out = _tree(tmp_path), tmp_path / "gh_output"
        proc = _run("check", "--tag", "v0.12.0-rc.1", "--releases", str(files["releases"]),
                    "--pending", str(files["pending"]),
                    "--pyproject", str(files["pyproject"]), "--notes-dir", str(files["notes"]),
                    "--floor-module", str(files["floor"]), "--github-output", str(out),
                    "--notes-out", str(tmp_path / "n"))
        assert proc.returncode == 0, proc.stderr
        assert "prerelease=true\n" in out.read_text()
        assert "title=v0.12.0-rc.1 [breakfix] [breaking]\n" in out.read_text()

    def test_version_prints_pyproject_in_semver(self, tmp_path):
        proc = _run("version", "--pyproject", str(_tree(tmp_path)["pyproject"]))
        assert (proc.returncode, proc.stdout) == (0, "0.12.0-rc.1\n")


class TestVerifyPrerelease:
    def _verify(self, tmp_path, view: dict, prerelease: str) -> subprocess.CompletedProcess:
        path = tmp_path / "view.json"
        path.write_text(json.dumps({"name": "v0.12.0-rc.1 [breakfix]", "body": "x", **view}))
        return _run("verify", "--release-json", str(path), "--class", "breakfix",
                    "--breaking", "false", "--prerelease", prerelease)

    @pytest.mark.parametrize("flag", [True, False])
    def test_the_flag_must_match(self, tmp_path, flag):
        assert self._verify(tmp_path, {"isPrerelease": flag}, str(flag).lower()).returncode == 0
        proc = self._verify(tmp_path, {"isPrerelease": not flag}, str(flag).lower())
        assert proc.returncode == 1 and "isPrerelease" in proc.stderr

    @pytest.mark.parametrize("view", [{}, {"isPrerelease": None}, {"isPrerelease": "true"},
                                      {"isPrerelease": 1}])
    def test_a_view_without_a_boolean_flag_is_refused(self, tmp_path, view):
        proc = self._verify(tmp_path, view, "true")
        assert proc.returncode == 1 and "isPrerelease" in proc.stderr

    def test_the_flag_argument_is_required(self, tmp_path):
        path = tmp_path / "view.json"
        path.write_text(json.dumps({"name": "v0.12.0", "body": "x", "isPrerelease": False}))
        proc = _run("verify", "--release-json", str(path), "--class", "breakfix",
                    "--breaking", "false")
        assert proc.returncode == 2


class TestWorkflow:
    @staticmethod
    def _publish() -> list[dict]:
        return yaml.safe_load(WORKFLOW.read_text())["jobs"]["publish"]["steps"]

    def test_the_gate_output_reaches_the_draft(self):
        workflow = yaml.safe_load(WORKFLOW.read_text())
        assert (workflow["jobs"]["build"]["outputs"]["prerelease"]
                == "${{ steps.release_class.outputs.prerelease }}")
        create = next(s for s in self._publish() if "action-gh-release" in (s.get("uses") or ""))
        assert create["with"]["prerelease"] == "${{ needs.build.outputs.prerelease }}"
        assert create["with"]["draft"] is True

    def test_draft_and_published_release_are_verified_with_the_flag(self):
        steps = self._publish()
        verifies = [i for i, s in enumerate(steps)
                    if "release-lint.py verify" in (s.get("run") or "")]
        publish = next(i for i, s in enumerate(steps) if "--draft=false" in (s.get("run") or ""))
        assert len(verifies) == 2 and verifies[0] < publish < verifies[1]
        for i in [*verifies, publish]:
            assert steps[i]["env"]["RELEASE_PRERELEASE"] == "${{ needs.build.outputs.prerelease }}"
        for i in verifies:
            run = steps[i]["run"]
            assert "--json name,body,isPrerelease" in run
            assert '--prerelease "$RELEASE_PRERELEASE"' in run
        assert '--prerelease="$RELEASE_PRERELEASE"' in steps[publish]["run"]


    def test_a_release_changelog_runs_from_the_previous_release(self):
        """Not from its own candidates: GitHub would pick the newest tag."""
        step = next(s for s in self._publish() if "generate-notes" in (s.get("run") or ""))
        assert step["env"]["RELEASE_PRERELEASE"] == "${{ needs.build.outputs.prerelease }}"
        run = step["run"]
        assert 'releases/latest" --jq .tag_name' in run
        assert '[[ "$RELEASE_PRERELEASE" == false ]]' in run
        assert '-f previous_tag_name="$previous"' in run and '"${since[@]}"' in run


class TestNotes:
    def _doc(self, tmp_path, tag="v0.12.0-rc.1") -> dict:
        files = _tree(tmp_path / tag, shipped="rc" not in tag)
        return json.loads(lint.compiled_notes(lint._tag_version(tag), files["notes"],
                                              files["releases"], files["floor"],
                                              files["pending"]))

    def test_a_candidate_has_its_release_notes_with_itself_in_the_table(self, tmp_path):
        doc = self._doc(tmp_path)
        assert doc["release"] == "0.12.0-rc.1"
        assert doc["releases"] == {"0.11.11": {"class": "breakfix", "breaking": False},
                                   "0.12.0-rc.1": {"class": "breakfix", "breaking": True}}
        notes = parse_notes(doc)
        assert notes.releases["0.12.0-rc.1"] == ReleaseInfo("breakfix", True)
        assert [e.id for e in notes.entries] == ["0.12.0-x"]
        assert [e.id for e in select(notes, "0.11.11").box_before] == ["0.12.0-x"]

    def test_the_guide_is_composed_for_the_candidate_only(self, tmp_path):
        raw = json.dumps(self._doc(tmp_path)).encode()
        assert compose_guide(raw, "0.12.0-rc.1", "0.11.11").target == "0.12.0-rc.1"
        for other in ("0.12.0", "0.12.0-rc.2"):
            with pytest.raises(NotesError, match="not .*the release asked for"):
                compose_guide(raw, other, "0.11.11")

    def test_a_box_on_a_candidate_is_shown_its_release_entries(self, tmp_path):
        raw = json.dumps(self._doc(tmp_path, "v0.12.0")).encode()
        guide = compose_guide(raw, "0.12.0", "0.12.0-rc.1")
        assert [e.id for e in guide.box_before] == ["0.12.0-x"]

    @pytest.mark.parametrize("change", [
        lambda d: d["releases"].update({"0.12.0": {"class": "feature", "breaking": True}}),
        lambda d: d["releases"].update({"0.12.0-rc.2": {"class": "feature", "breaking": True}}),
        lambda d: d["releases"].pop("0.12.0-rc.1"),
        lambda d: d.update(release="0.12.0-rc.0"),
        lambda d: d.update(release="0.12.0-beta.1"),
        lambda d: d.update(release="0.12.0rc1"),
    ])
    def test_a_tampered_candidate_doc_is_refused(self, tmp_path, change):
        doc = self._doc(tmp_path)
        change(doc)
        with pytest.raises(NotesError):
            parse_notes(doc)

    def test_a_release_doc_lists_no_candidate(self, tmp_path):
        doc = self._doc(tmp_path, "v0.12.0")
        doc["releases"]["0.12.0-rc.1"] = {"class": "feature", "breaking": False}
        with pytest.raises(NotesError):
            parse_notes(doc)

    @pytest.mark.parametrize("installed,crossed", [("0.11.11", "0.12.0-rc.1"),
                                                   ("0.12.0-rc.1", "")])
    def test_the_shim_gate_reads_a_candidate_as_its_release(self, tmp_path, installed, crossed):
        """A candidate of a breaking release is gated as the release is."""
        notes = tmp_path / "upgrade-notes.json"
        notes.write_text(json.dumps(self._doc(tmp_path)))
        proc = subprocess.run(
            [BASH, "-c", f'source "{SHIM_D}/gate.sh"; crossing_breaking "$@"', "_",
             str(notes), installed, "0.12.0-rc.1"], capture_output=True, text=True)
        assert (proc.returncode, proc.stdout.strip()) == (0, crossed), proc.stderr


def _shim_regexp() -> str:
    text = (SHIM_D / "release.sh").read_text()
    return re.search(r"^COSIGN_CERT_IDENTITY_REGEXP='([^']+)'", text, re.M).group(1)


ID = "https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/"
ACCEPTED = [f"{ID}tags/v0.12.0", f"{ID}tags/v0.12.0-rc.1", f"{ID}tags/v1.2.3-rc.10",
            f"{ID}tags/v10.20.30"]
REFUSED = [
    f"{ID}heads/v0.12.0-rc.1", f"{ID}heads/main", f"{ID}pull/1/merge",
    f"{ID}tags/v0.12.0-rc.0", f"{ID}tags/v0.12.0-rc.01", f"{ID}tags/v0.12.0-rc1",
    f"{ID}tags/v0.12.0rc1", f"{ID}tags/v0.12.0-RC.1", f"{ID}tags/v0.12.0-beta.1",
    f"{ID}tags/v0.12.0-rc.1.1", f"{ID}tags/v0.12.0-rc.", f"{ID}tags/v0.12.0-rc.1-x",
    f"{ID}tags/v0.12.0-rc.1+build", f"{ID}tags/v0.12.0-rc.1/x", f"{ID}tags/v0.12",
    f"{ID}tags/cli-v0.12.0", f"{ID}tags/v0.12.0-rc.1\nx", f"{ID}tags/v0.12.0-rc.1\n",
    "https://github.com/fork/boxmunge/.github/workflows/release.yml@refs/tags/v0.12.0-rc.1",
    "https://github.com/boxmunge/boxmunge-fork/.github/workflows/release.yml@refs/tags/v0.12.0",
    "https://github.com/boxmunge/boxmunge/.github/workflows/cosign-rehearsal.yml@refs/tags/v0.12.0-rc.1",
    "https://github.com/boxmunge/boxmunge/.github/workflows/release.yaml@refs/tags/v0.12.0-rc.1",
    "https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v0.12.0-rc.1@x",
    "https://githubXcom/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v0.12.0",
    "prefix-" + f"{ID}tags/v0.12.0",
]


class TestSigningIdentity:
    """The pin as cosign applies it and as grep -E reads it. Under RE2
    (cosign) `$` is the end of the text; Python's `$` also matches before a
    final newline, so the Python side uses re.fullmatch, which does not."""

    @pytest.mark.parametrize("identity", ACCEPTED)
    def test_this_repository_release_workflow_on_a_release_tag(self, identity):
        assert re.fullmatch(_shim_regexp(), identity)
        assert subprocess.run(["grep", "-qE", _shim_regexp()], input=identity,
                              text=True).returncode == 0

    @pytest.mark.parametrize("identity", REFUSED)
    def test_anything_else_is_refused(self, identity):
        assert not re.fullmatch(_shim_regexp(), identity)
        if "\n" not in identity:  # grep matches line by line
            assert subprocess.run(["grep", "-qE", _shim_regexp()], input=identity,
                                  text=True).returncode == 1

    def test_the_release_part_is_unchanged_for_releases(self):
        """Release candidates add an optional suffix; nothing else moved."""
        assert _shim_regexp() == (
            r"^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml"
            r"@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$")


RELEASE_SAMPLES = ["0.12.0", "0.0.0", "10.20.30", "0.12.0-rc.1", "1.0.0-rc.9999",
                   "99999.99999.99999", "01.2.3", "1.02.3", "1.2.03", "1.2.3-rc.0",
                   "1.2.3-rc.01", "1.2.3-rc.10000", "123456.0.0", "1.2.3-rc1", "1.2.3rc1",
                   "1.2.3-beta.1", "1.2.3-rc.1.1", "1.2.3+b", "v1.2.3", "1.2", ""]


@pytest.mark.parametrize("version", RELEASE_SAMPLES)
def test_the_shim_release_grammar_is_release_versions(version):
    """The shim's RELEASE_RE (bash) accepts exactly what release_version does."""
    from boxmunge import release_version
    shim = subprocess.run([BASH, "-c", f'source "{SHIM_D}/release.sh"; [[ "$1" =~ $RELEASE_RE ]]',
                           "_", version], capture_output=True).returncode == 0
    try:
        release_version.parse(version)
        python = True
    except release_version.ReleaseVersionError:
        python = False
    assert shim is python


def _policy(tmp_path: Path, version: str, mode: str, installed: str) -> subprocess.CompletedProcess:
    (tmp_path / "version").write_text(installed + "\n")
    script = (f'log() {{ :; }}; die() {{ echo "FATAL: $*" >&2; exit 1; }}; '
              f'die_logged() {{ die "$1"; }}; '
              f'source "{SHIM_D}/state.sh"; source "{SHIM_D}/release.sh"; '
              f'LAST_RELEASE_WITHOUT_MCP_LOCK=0.10.1; BIN_DIR=/bin; '
              f'BLOCKLIST_FILE="{tmp_path}/blocklist.json"; VERSION_FILE="{tmp_path}/version"; '
              f'check_policy "$1" "$2" && echo allowed')
    return subprocess.run([BASH, "-c", script, "_", version, mode],
                          capture_output=True, text=True)


class TestShimPolicy:
    def test_auto_update_never_installs_a_pre_release(self, tmp_path):
        proc = _policy(tmp_path, "0.12.0-rc.1", "run", "0.11.11")
        assert proc.returncode == 1 and "pre-release" in proc.stderr
        assert "upgrade --target 0.12.0-rc.1" in proc.stderr

    @pytest.mark.parametrize("mode", ["run", "target", "force"])
    @pytest.mark.parametrize("version", ["0.12.1-beta", "0.12.0-rc.0", "0.12.0-rc1", "0.12.0+x"])
    def test_a_version_that_is_no_release_is_refused(self, tmp_path, version, mode):
        proc = _policy(tmp_path, version, mode, "0.11.11")
        assert proc.returncode == 1 and "Invalid version" in proc.stderr

    @pytest.mark.parametrize("version,installed", [
        ("0.12.0-rc.1", "0.11.11"), ("0.12.0-rc.2", "0.12.0-rc.1"), ("0.12.0", "0.12.0-rc.1")])
    def test_by_name_a_candidate_installs_and_a_candidate_box_moves_on(
            self, tmp_path, version, installed):
        proc = _policy(tmp_path, version, "target", installed)
        assert proc.stdout.strip() == "allowed", proc.stderr

    def test_auto_update_still_installs_a_release(self, tmp_path):
        assert _policy(tmp_path, "0.12.0", "run", "0.12.0-rc.1").stdout.strip() == "allowed"

    @pytest.mark.parametrize("version,installed", [("0.12.0-rc.1", "0.12.0"),
                                                   ("0.12.0-rc.1", "0.12.0-rc.2")])
    def test_a_candidate_is_older_than_its_release(self, tmp_path, version, installed):
        proc = _policy(tmp_path, version, "target", installed)
        assert proc.returncode == 1 and "downgrade" in proc.stderr

    def test_a_blocklisted_candidate_does_not_block_its_release(self, tmp_path):
        (tmp_path / "blocklist.json").write_text(json.dumps({"0.12.0-rc.1": {"reason": "x"}}))
        assert _policy(tmp_path, "0.12.0", "target", "0.11.11").stdout.strip() == "allowed"
        proc = _policy(tmp_path, "0.12.0-rc.1", "target", "0.11.11")
        assert proc.returncode == 1 and "blocklisted" in proc.stderr


class TestDiscovery:
    @patch("urllib.request.OpenerDirector.open")
    def test_a_box_on_a_candidate_asks_nobody_and_says_how_to_move(self, mock_open, tmp_path):
        result = discover_update(_setup(tmp_path, "0.12.0-rc.1"), mode="breakfix")
        assert result["action"] == "error" and mock_open.call_count == 0
        assert "0.12.0-rc.1" in result["message"]
        assert "upgrade --target 0.12.0" in result["message"]

    @pytest.mark.parametrize("mode", ["security", "breakfix", "latest"])
    @patch("urllib.request.OpenerDirector.open")
    def test_an_offered_candidate_breaks_the_contract(self, mock_open, tmp_path, mode):
        cls = {"security": "security", "breakfix": "breakfix", "latest": "feature"}[mode]
        mock_open.return_value = _endpoint(**{mode: _offer("0.12.0-rc.1", cls)})
        result = discover_update(_setup(tmp_path, "0.11.11"), mode=mode)
        assert result["action"] == "error" and "X.Y.Z" in result["message"]

    @pytest.mark.parametrize("version", ["0.12.0\n", "0.\u0661\u0662.0", "0.12.0 "])
    @patch("urllib.request.OpenerDirector.open")
    def test_an_offer_must_be_exactly_ascii_x_y_z(self, mock_open, tmp_path, version):
        mock_open.return_value = _endpoint(security=_offer(version, "security"))
        result = discover_update(_setup(tmp_path, "0.11.11"), mode="security")
        assert result["action"] == "error" and "X.Y.Z" in result["message"]

    def test_the_github_fallback_takes_exact_ascii_tags_only(self):
        raw = [_gh_release("0.12.0\n"), _gh_release("0.\u0661\u0662.0"), _gh_release("0.11.11")]
        assert [r["version"] for r in parse_github_releases(raw)] == ["0.11.11"]

    def test_the_github_fallback_drops_candidates_flagged_or_not(self):
        raw = [_gh_release("0.12.0-rc.1", prerelease=True),
               _gh_release("0.12.0-rc.2", title="v0.12.0-rc.2 [security]"),
               _gh_release("0.11.11")]
        assert [r["version"] for r in parse_github_releases(raw)] == ["0.11.11"]

    @patch("urllib.request.OpenerDirector.open")
    def test_the_fallback_never_offers_a_candidate(self, mock_open, tmp_path):
        mock_open.side_effect = [OSError("down"), _github(
            [_gh_release("0.12.0-rc.1", title="v0.12.0-rc.1 [security]")])]
        result = discover_update(_setup(tmp_path, "0.11.11"), mode="security")
        assert result["action"] == "up_to_date" and result["source"] == "github"


def test_releases_json_never_lists_a_candidate():
    catalog = lint._catalog()
    entry = {"version": "0.12.0-rc.1", "class": "feature", "breaking": False,
             "url": f"{catalog.RELEASE_URL_PREFIX}0.12.0-rc.1"}
    with pytest.raises(catalog.ReleaseCatalogError, match="not X.Y.Z"):
        catalog.validate_releases({"releases": [entry]}, source="t")
    listed = {r["version"] for r in catalog.load_releases(lint.RELEASES_JSON)}
    assert not [v for v in listed if "-" in v]


def test_the_cli_installer_pins_the_same_identity_but_never_a_candidate_tag():
    sys.path.insert(0, str(REPO / "cli" / "src"))
    try:
        from boxmunge_cli.server_setup import release as cli_release
    except ImportError:
        pytest.skip("the client's dependencies are not installed")
    finally:
        sys.path.remove(str(REPO / "cli" / "src"))
    assert cli_release.COSIGN_CERT_IDENTITY_REGEXP == _shim_regexp()
    with pytest.raises(cli_release.ReleaseError):
        cli_release.validate_tag("v0.12.0-rc.1")
