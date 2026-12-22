# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/release-lint.py, the release workflow's class gate."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from boxmunge.release_selection import (
    github_release_breaking, github_release_class, github_release_held,
)
from tests.release_lint_helpers import REPO, SCRIPT, lint, write_tree


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), *args],
                          capture_output=True, text=True, check=False)


def _notes_args(files: dict) -> tuple[str, ...]:
    return "--notes-dir", str(files["notes"]), "--floor-module", str(files["floor"])


class TestCheck:
    @pytest.mark.parametrize("cls,marker", [
        ("security", "[security]"), ("breakfix", "[breakfix]"),
    ])
    def test_listed_version_yields_class_title_and_notes(self, tmp_path, cls, marker):
        files = write_tree(tmp_path, "0.11.1", [("0.11.1", cls), ("0.11.0", "feature")])
        plan = lint.plan_release("v0.11.1", files["releases"], files["pyproject"],
                              files["pending"])
        assert plan.release_class == cls
        assert plan.title == f"v0.11.1 {marker}"
        assert plan.notes.startswith(marker)

    def test_generated_notes_classify_as_listed(self, tmp_path):
        """The marker we generate is read back by boxes as the listed class."""
        for cls in ("security", "breakfix"):
            files = write_tree(tmp_path, "0.11.1", [("0.11.1", cls)])
            plan = lint.plan_release("v0.11.1", files["releases"], files["pyproject"],
                              files["pending"])
            release = {"name": plan.title, "body": plan.notes}
            assert github_release_class(release) == cls
            assert lint.classify_release(plan.title, plan.notes) == cls

    def test_breakfix_preamble_says_non_breaking(self):
        text = lint.PREAMBLE["breakfix"]
        assert "Non-breaking release" in text and "installs automatically" in text
        assert "fall behind" in text
        assert "break-fix" not in text.lower() and "critical" not in text.lower()

    def test_unlisted_version_fails(self, tmp_path):
        files = write_tree(tmp_path, "0.11.2", [("0.11.1", "feature")])
        with pytest.raises(lint.ReleaseLintError, match="0.11.2"):
            lint.plan_release("v0.11.2", files["releases"], files["pyproject"],
                              files["pending"])

    def test_invalid_class_fails(self, tmp_path):
        files = write_tree(tmp_path, "0.11.1", [("0.11.1", "urgent")])
        with pytest.raises(lint.ReleaseLintError, match="urgent"):
            lint.plan_release("v0.11.1", files["releases"], files["pyproject"],
                              files["pending"])

    def test_tag_must_match_pyproject_version(self, tmp_path):
        files = write_tree(tmp_path, "0.11.0", [("0.11.1", "feature")])
        with pytest.raises(lint.ReleaseLintError, match="pyproject"):
            lint.plan_release("v0.11.1", files["releases"], files["pyproject"],
                              files["pending"])

    @pytest.mark.parametrize("tag", [
        "0.11.1", "v0.11", "cli-v0.11.1", "V0.11.1", "v0.11.1rc1", "v0.11.1-rc1",
        "v0.11.1-rc.0", "v0.11.1-rc.01", "v0.11.1-RC.1", "v0.11.1-beta.1",
        "v0.11.1-rc.1.1", "v0.11.1-rc.1+build", "v0.11.1+build", "v0.11.1\n",
        "v0.11.1-rc.1\n", "v00.11.1", "refs/tags/v0.11.1", "vv0.11.1"])
    def test_malformed_tag_fails(self, tmp_path, tag):
        files = write_tree(tmp_path, "0.11.1", [("0.11.1", "feature")])
        with pytest.raises(lint.ReleaseLintError, match="is not vX.Y.Z or vX.Y.Z-rc.N"):
            lint.plan_release(tag, files["releases"], files["pyproject"],
                              files["pending"])

    def test_repository_releases_json_lists_pyproject_version(self):
        """Whatever version pyproject.toml declares is recorded in a valid
        releases.json. (The breaking-bumps-minor rule is checked when that
        version is tagged; already-released versions are not re-judged.)"""
        from boxmunge.release_version import final, is_candidate
        version = lint.pyproject_release(REPO / "pyproject.toml")
        listed = {r["version"] for r in lint._catalog().load_releases(lint.RELEASES_JSON)}
        pending = lint.load_pending(lint.PENDING_JSON)
        if is_candidate(version):  # its release is pending, and not offered yet
            assert pending is not None and pending["version"] == final(version)
            assert final(version) not in listed
        else:
            assert version in listed
            assert pending is None or pending["version"] != version


class TestBreaking:
    def test_breaking_release_gets_marker_in_title_and_notes(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "security", True)])
        plan = lint.plan_release("v0.12.0", files["releases"], files["pyproject"],
                              files["pending"])
        assert plan.breaking is True
        assert plan.title == "v0.12.0 [security] [breaking]"
        assert "[security]" in plan.notes and "[breaking]" in plan.notes

    def test_breaking_release_title_and_notes(self, tmp_path):
        """A breaking release is breakfix on the wire; its notes say breaking only."""
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "breakfix", True)])
        plan = lint.plan_release("v0.12.0", files["releases"], files["pyproject"],
                              files["pending"])
        assert plan.title == "v0.12.0 [breakfix] [breaking]"
        assert plan.notes == lint.BREAKING_PREAMBLE + "\n"
        assert lint.classify_release(plan.title, plan.notes) == "breakfix"
        assert lint.is_breaking(plan.title, plan.notes)

    def test_non_breaking_release_carries_no_breaking_marker(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security", False)])
        plan = lint.plan_release("v0.12.1", files["releases"], files["pyproject"],
                              files["pending"])
        assert plan.breaking is False
        assert "[breaking]" not in plan.title.lower() + plan.notes.lower()

    def test_breaking_patch_release_fails(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security", True)])
        with pytest.raises(lint.ReleaseLintError, match="minor"):
            lint.plan_release("v0.12.1", files["releases"], files["pyproject"],
                              files["pending"])

    def test_historical_breaking_patch_does_not_block_another_tag(self, tmp_path):
        """The rule judges the tag being released, not earlier entries."""
        files = write_tree(tmp_path, "0.10.2", [("0.10.2", "breakfix"),
                                                ("0.10.1", "security", True)])
        plan = lint.plan_release("v0.10.2", files["releases"], files["pyproject"],
                              files["pending"])
        assert plan.release_class == "breakfix"

    def test_entry_without_breaking_fails(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "feature")])
        data = json.loads(files["releases"].read_text())
        del data["releases"][0]["breaking"]
        files["releases"].write_text(json.dumps(data))
        with pytest.raises(lint.ReleaseLintError, match="breaking"):
            lint.plan_release("v0.12.0", files["releases"], files["pyproject"],
                              files["pending"])

    @pytest.mark.parametrize("cls", ["security", "breakfix"])
    @pytest.mark.parametrize("breaking", [True, False])
    def test_generated_text_reads_back_as_listed(self, tmp_path, cls, breaking):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", cls, breaking)])
        plan = lint.plan_release("v0.12.0", files["releases"], files["pyproject"],
                              files["pending"])
        assert lint.classify_release(plan.title, plan.notes) == cls
        assert lint.is_breaking(plan.title, plan.notes) is breaking
        lint.verify_release(plan.title, plan.notes, cls, breaking)


class TestVerify:
    @pytest.mark.parametrize("name,body,expected", [
        ("v0.11.1 [security]", "[security] fix\n\n## What's Changed", "security"),
        ("v0.11.1 [breakfix]", "[breakfix] fix", "breakfix"),
        ("v0.11.1", "Feature release.", "feature"),
    ])
    def test_matching_release_passes(self, name, body, expected):
        lint.verify_release(name, body, expected, False)

    def test_breaking_release_with_markers_passes(self):
        lint.verify_release("v0.12.0 [security] [breaking]",
                            "[security] x\n[breaking] y", "security", True)

    def test_breaking_marker_missing_fails(self):
        with pytest.raises(lint.ReleaseLintError, match="breaking"):
            lint.verify_release("v0.12.0 [security]", "[security] x", "security", True)

    def test_breaking_marker_missing_from_title_fails(self):
        with pytest.raises(lint.ReleaseLintError, match="title"):
            lint.verify_release("v0.12.0 [security]", "[security] x [breaking] y",
                                "security", True)

    def test_smuggled_breaking_marker_fails(self):
        """A non-breaking release whose generated notes quote a PR titled
        '[breaking] ...' would stop boxes crossing it via the GitHub fallback."""
        body = "[security] x\n\n## What's Changed\n* [breaking] drop old flag by @dev"
        with pytest.raises(lint.ReleaseLintError, match="breaking"):
            lint.verify_release("v0.12.1 [security]", body, "security", False)

    def test_generated_notes_smuggling_a_marker_fail(self):
        """A feature release whose auto-generated notes quote a PR titled
        '[security] ...' would be auto-applied by GitHub-fallback boxes."""
        body = "Feature release.\n\n## What's Changed\n* [security] tighten X by @dev"
        with pytest.raises(lint.ReleaseLintError, match="security"):
            lint.verify_release("v0.11.1", body, "feature", False)

    def test_breakfix_release_with_security_marker_fails(self):
        with pytest.raises(lint.ReleaseLintError):
            lint.verify_release("v0.11.1 [breakfix]", "[breakfix]\n* [security] x", "breakfix",
                                False)

    def test_missing_marker_fails(self):
        with pytest.raises(lint.ReleaseLintError, match="breakfix"):
            lint.verify_release("v0.11.1", "notes", "breakfix", False)

    @pytest.mark.parametrize("name,body", [
        ("x [Security]", ""), ("x", "[BREAKFIX]"), ("x", "plain"), ("", "[breakfix] [security]"),
    ])
    def test_marker_rule_matches_box_side_rule(self, name, body):
        assert lint.classify_release(name, body) == github_release_class(
            {"name": name, "body": body})

    @pytest.mark.parametrize("name,body", [
        ("x [Breaking]", ""), ("x", "notes\n[BREAKING] y"), ("x", "breaking change"),
        ("", ""), ("v0.12.0 [security] [breaking]", "[security]"),
    ])
    def test_breaking_rule_matches_box_side_rule(self, name, body):
        assert lint.is_breaking(name, body) == github_release_breaking(
            {"name": name, "body": body})


class TestHeldMarker:
    """[held] in a release title is the GitHub twin of a circuit-breaker hold.
    It is the maintainer's edit after publishing, never part of a draft."""

    @pytest.mark.parametrize("name,body", [
        ("v0.11.5 [security] [held]", ""), ("v0.11.5 [security]", "notes"),
        ("v0.11.5", "* [held] quoted from a PR title"), ("x [HELD]", ""),
    ])
    def test_held_rule_matches_box_side_rule(self, name, body):
        assert lint.is_held(name) == github_release_held({"name": name, "body": body})

    @pytest.mark.parametrize("name,body", [
        ("v0.11.5 [security] [held]", "[security] x"),
        ("v0.11.5 [security]", "[security] x\n* [held] by @dev"),
    ])
    def test_a_draft_carrying_the_marker_fails(self, name, body):
        with pytest.raises(lint.ReleaseLintError, match=r"\[held\]"):
            lint.verify_release(name, body, "security", False)

    def test_audit_passes_when_github_holds_exactly_the_named_versions(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security"), ("0.12.0", "feature")])
        held = lint.audit_releases(files["releases"], [
            _gh("0.12.1", "v0.12.1 [security] [held]"), _gh("0.12.0")], held={"0.12.1"})
        assert held == ["v0.12.1"]

    def test_audit_reports_a_hold_github_lacks_or_one_nobody_named(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security"), ("0.12.0", "security")])
        with pytest.raises(lint.ReleaseLintError) as err:
            lint.audit_releases(files["releases"], [
                _gh("0.12.1", "v0.12.1 [security]"), _gh("0.12.0", "v0.12.0 [security] [held]")],
                held={"0.12.1"})
        message = str(err.value)
        assert "v0.12.1: held, but its GitHub title lacks [held]" in message
        assert "v0.12.0: its GitHub title carries [held]" in message

    def test_audit_reports_a_marker_in_the_notes_that_does_nothing(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security")])
        with pytest.raises(lint.ReleaseLintError, match="notes"):
            lint.audit_releases(files["releases"], [
                _gh("0.12.1", "v0.12.1 [security]", body="[held]")], held={"0.12.1"})

    def test_audit_refuses_holding_an_unlisted_version(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security")])
        with pytest.raises(lint.ReleaseLintError, match="0.9.9"):
            lint.audit_releases(files["releases"], [_gh("0.12.1", "v0.12.1 [security]")],
                                held={"0.9.9"})

    def test_cli_takes_the_held_versions(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [("0.12.1", "security")])
        gh = tmp_path / "gh.json"
        gh.write_text(json.dumps([_gh("0.12.1", "v0.12.1 [security] [held]")]))
        args = ("audit", "--github-releases", str(gh), "--releases", str(files["releases"]))
        assert _run(*args).returncode == 1
        proc = _run(*args, "--held", "0.12.1")
        assert proc.returncode == 0, proc.stderr
        assert "held on GitHub: v0.12.1" in proc.stdout


class TestCli:
    def test_check_writes_outputs_and_notes(self, tmp_path):
        files = write_tree(tmp_path, "0.11.1", [("0.11.1", "breakfix")])
        out, notes = tmp_path / "gh_output", tmp_path / "notes.md"
        proc = _run("check", "--tag", "v0.11.1", "--releases", str(files["releases"]),
                    "--pending", str(files["pending"]),
                    "--pyproject", str(files["pyproject"]), *_notes_args(files),
                    "--github-output", str(out), "--notes-out", str(notes))
        assert proc.returncode == 0, proc.stderr
        assert "class=breakfix" in out.read_text()
        assert "breaking=false" in out.read_text()
        assert "title=v0.11.1 [breakfix]" in out.read_text()
        assert notes.read_text().startswith("[breakfix]")

    def test_check_failure_is_loud(self, tmp_path):
        files = write_tree(tmp_path, "0.11.2", [("0.11.1", "feature")])
        proc = _run("check", "--tag", "v0.11.2", "--releases", str(files["releases"]),
                    "--pending", str(files["pending"]),
                    "--pyproject", str(files["pyproject"]), *_notes_args(files),
                    "--github-output", str(tmp_path / "o"), "--notes-out", str(tmp_path / "n"))
        assert proc.returncode == 1
        assert proc.stderr.startswith("ERROR:")

    def test_verify_reads_gh_release_view_json(self, tmp_path):
        view = tmp_path / "release.json"
        view.write_text(json.dumps({"name": "v0.11.1", "body": "* [security] x",
                                    "tagName": "v0.11.1", "isDraft": True}))
        proc = _run("verify", "--release-json", str(view), "--class", "breakfix",
                    "--breaking", "false", "--prerelease", "false")
        assert proc.returncode == 1
        assert "security" in proc.stderr

    def test_verify_passes(self, tmp_path):
        view = tmp_path / "release.json"
        view.write_text(json.dumps({"name": "v0.11.1 [security]", "body": "[security]",
                                    "tagName": "v0.11.1", "isDraft": True,
                                    "isPrerelease": False}))
        proc = _run("verify", "--release-json", str(view), "--class", "security",
                    "--breaking", "false", "--prerelease", "false")
        assert proc.returncode == 0, proc.stderr

    def test_check_writes_breaking_output(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "breakfix", True)])
        out = tmp_path / "gh_output"
        proc = _run("check", "--tag", "v0.12.0", "--releases", str(files["releases"]),
                    "--pending", str(files["pending"]),
                    "--pyproject", str(files["pyproject"]), *_notes_args(files),
                    "--github-output", str(out), "--notes-out", str(tmp_path / "n"))
        assert proc.returncode == 0, proc.stderr
        assert "breaking=true" in out.read_text()
        assert "title=v0.12.0 [breakfix] [breaking]" in out.read_text()

    def test_verify_checks_breaking(self, tmp_path):
        view = tmp_path / "release.json"
        view.write_text(json.dumps({"name": "v0.12.0 [breakfix]", "body": "Non-breaking.",
                                    "isPrerelease": False}))
        proc = _run("verify", "--release-json", str(view), "--class", "breakfix",
                    "--breaking", "true", "--prerelease", "false")
        assert proc.returncode == 1
        assert "breaking" in proc.stderr


class TestWorkflowWiring:
    """release.yml must gate on the lint before building and publish only a
    verified release."""

    @staticmethod
    def _steps() -> list[dict]:
        import yaml
        workflow = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())
        return [step for job in workflow["jobs"].values() for step in job["steps"]]

    def _index(self, steps: list[dict], needle: str) -> int:
        hits = [i for i, s in enumerate(steps) if needle in (s.get("run") or "")]
        assert hits, f"no release.yml step runs {needle!r}"
        return hits[0]

    def test_lint_runs_before_build(self):
        steps = self._steps()
        assert self._index(steps, "release-lint.py check") < self._index(steps, "make installer")

    def test_release_is_drafted_verified_then_published(self):
        steps = self._steps()
        create = next(i for i, s in enumerate(steps)
                      if "action-gh-release" in (s.get("uses") or ""))
        assert steps[create]["with"]["draft"] is True
        assert steps[create]["with"]["body_path"] == "dist/release-notes.md"
        verify = self._index(steps, "release-lint.py verify")
        publish = self._index(steps, "--draft=false")
        assert create < verify < publish

    def test_verify_is_given_the_breaking_flag_from_the_gate(self):
        import yaml
        workflow = yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())
        build = workflow["jobs"]["build"]
        assert build["outputs"]["breaking"] == "${{ steps.release_class.outputs.breaking }}"
        steps = workflow["jobs"]["publish"]["steps"]
        verify = steps[self._index(steps, "release-lint.py verify")]
        assert '--breaking "$RELEASE_BREAKING"' in verify["run"]
        assert verify["env"]["RELEASE_BREAKING"] == "${{ needs.build.outputs.breaking }}"


class TestWorkflowPrivileges:
    """F-11 / D-34: build without write or OIDC tokens; any signing failure
    fails the workflow instead of publishing an unsigned release."""

    @staticmethod
    def _workflow() -> dict:
        import yaml
        return yaml.safe_load((REPO / ".github" / "workflows" / "release.yml").read_text())

    def test_top_level_permissions_are_read_only(self):
        assert self._workflow()["permissions"] == {"contents": "read"}

    def test_job_that_runs_third_party_code_is_read_only(self):
        jobs = self._workflow()["jobs"]
        for name, job in jobs.items():
            runs = " ".join(s.get("run") or "" for s in job["steps"])
            if "pip install" in runs or "pytest" in runs:
                assert job["permissions"] == {"contents": "read"}, name

    def test_only_the_publish_job_holds_write_and_oidc(self):
        jobs = self._workflow()["jobs"]
        privileged = [n for n, j in jobs.items()
                      if j.get("permissions", {}).get("id-token") == "write"
                      or j.get("permissions", {}).get("contents") == "write"]
        assert privileged == ["publish"]
        assert jobs["publish"]["needs"] == ["build", "idp-image", "idp-sbom"]

    def test_no_step_may_fail_softly(self):
        gated = []
        for job in self._workflow()["jobs"].values():
            for step in job["steps"]:
                assert "continue-on-error" not in step, step.get("name")
                if "if" in step:
                    gated.append((step.get("name"), step["if"]))
        # The one exception: the identity service SBOMs exist only from 0.14.0
        # (tests/test_release_idp_workflow.py); the pin step needs them then.
        assert gated == [("Download the identity service SBOMs", "needs.build.outputs.idp == 'true'")]

    def test_signing_precedes_release_and_all_files_required(self):
        steps = self._workflow()["jobs"]["publish"]["steps"]
        sign = next(i for i, s in enumerate(steps) if "cosign sign-blob" in (s.get("run") or ""))
        create = next(i for i, s in enumerate(steps)
                      if "action-gh-release" in (s.get("uses") or ""))
        assert sign < create
        assert steps[create]["with"]["fail_on_unmatched_files"] is True


def _gh(version: str, name: str = "", body: str = "", **extra) -> dict:
    return {"tag_name": f"v{version}", "name": name or f"v{version}", "body": body,
            "draft": False, "prerelease": False, **extra}


class TestAudit:
    """Published GitHub release text must read as releases.json says, or
    GitHub-fallback boxes would select differently from the service."""

    def test_matching_releases_pass(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "security", True),
                                                ("0.11.0", "feature")])
        lint.audit_releases(files["releases"], [
            _gh("0.12.0", "v0.12.0 [security] [breaking]"), _gh("0.11.0")])

    def test_reports_every_mismatch(self, tmp_path):
        files = write_tree(tmp_path, "0.12.1", [
            ("0.12.1", "breakfix"), ("0.12.0", "feature", True), ("0.11.0", "feature")])
        with pytest.raises(lint.ReleaseLintError) as err:
            lint.audit_releases(files["releases"], [
                _gh("0.12.1", "v0.12.1"), _gh("0.12.0", "v0.12.0")])
        message = str(err.value)
        assert "v0.12.1" in message and "breakfix" in message
        assert "v0.12.0" in message and "[breaking]" in message
        assert "v0.11.0" in message and "no published" in message

    def test_drafts_do_not_count_as_published(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "feature")])
        with pytest.raises(lint.ReleaseLintError, match="no published"):
            lint.audit_releases(files["releases"], [_gh("0.12.0", draft=True)])

    def test_cli_accepts_slurped_pages(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "feature"), ("0.11.0", "feature")])
        gh = tmp_path / "gh.json"
        gh.write_text(json.dumps([[_gh("0.12.0")], [_gh("0.11.0")]]))
        proc = _run("audit", "--github-releases", str(gh), "--releases", str(files["releases"]))
        assert proc.returncode == 0, proc.stderr

    def test_cli_failure_is_loud(self, tmp_path):
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "feature", True)])
        gh = tmp_path / "gh.json"
        gh.write_text(json.dumps([_gh("0.12.0")]))
        proc = _run("audit", "--github-releases", str(gh), "--releases", str(files["releases"]))
        assert proc.returncode == 1
        assert proc.stderr.startswith("ERROR:")
