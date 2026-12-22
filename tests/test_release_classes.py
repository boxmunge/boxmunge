# SPDX-License-Identifier: Apache-2.0
"""Release classes: owners see non-breaking, breaking and security; the wire
keeps breakfix, the breaking flag and security, because old boxes' upgrade
shims refuse any class name they do not know. `feature` is historical:
still parsed, refused for new releases by scripts/release-lint.py."""
from __future__ import annotations

import importlib.util
import json

import pytest

from boxmunge import release_selection, upgrade_notes
from boxmunge.blocked_update import CLASS_WORD, alert_text
from tests.release_lint_helpers import REPO, lint, write_tree

WIRE_CLASSES = ("feature", "breakfix", "security")


def _catalog():
    path = REPO / "services" / "version-check" / "release_catalog.py"
    spec = importlib.util.spec_from_file_location("release_catalog_pin", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestWireUnchanged:
    def test_box_release_classes_pinned(self):
        assert release_selection.RELEASE_CLASSES == WIRE_CLASSES
        assert release_selection.AUTO_CLASSES == frozenset({"breakfix", "security"})
        assert release_selection.MODES == ("security", "breakfix", "latest")

    def test_upgrade_notes_classes_pinned(self):
        assert upgrade_notes.CLASSES == WIRE_CLASSES

    def test_service_release_classes_pinned(self):
        catalog = _catalog()
        assert catalog.RELEASE_CLASSES == WIRE_CLASSES
        assert catalog.BREAKFIX_CLASSES == frozenset({"breakfix", "security"})

    def test_service_answer_keys_and_status_unchanged(self):
        catalog = _catalog()
        offer = {"version": "0.13.7", "url": "u", "class": "breakfix"}
        body = catalog.check_response(
            {"security": None, "breakfix": offer, "latest": offer}, [], None)
        assert set(body) == {"status", "security", "breakfix", "latest", "blocked"}
        assert body["status"] == "breakfix_update_available"
        assert body["breakfix"] == offer

    def test_shim_accepts_exactly_the_wire_classes(self):
        shim = (REPO / "scripts" / "boxmunge-upgrade").read_text()
        assert '""|feature|breakfix|security) ;;' in shim

    def test_github_markers_unchanged(self):
        assert lint.MARKERS == {"security": "[security]", "breakfix": "[breakfix]"}
        assert lint.BREAKING_MARKER == "[breaking]"
        assert release_selection.github_release_class({"name": "v1.0.0", "body": ""}) == "feature"


class TestFeatureRetired:
    def test_new_feature_release_refused_explaining_breakfix(self, tmp_path):
        files = write_tree(tmp_path, "0.13.6", [("0.13.6", "feature"), ("0.13.0", "feature", True)])
        with pytest.raises(lint.ReleaseLintError) as e:
            lint.plan_release("v0.13.6", files["releases"], files["pyproject"], files["pending"])
        assert "retired" in str(e.value) and '"class": "breakfix"' in str(e.value)
        assert '"breaking": false' in str(e.value)

    def test_new_feature_tag_refused_even_below_the_line(self, tmp_path):
        """The release being tagged is new whatever its number."""
        files = write_tree(tmp_path, "0.12.0", [("0.12.0", "feature", True)])
        with pytest.raises(lint.ReleaseLintError, match="retired"):
            lint.plan_release("v0.12.0", files["releases"], files["pyproject"], files["pending"])

    def test_feature_entry_after_the_line_refused_for_any_tag(self, tmp_path):
        files = write_tree(tmp_path, "0.13.8", [("0.13.8", "breakfix"), ("0.13.7", "feature")])
        with pytest.raises(lint.ReleaseLintError, match="0.13.7.*retired"):
            lint.plan_release("v0.13.8", files["releases"], files["pyproject"], files["pending"])

    def test_pending_feature_refused(self, tmp_path):
        files = write_tree(tmp_path, "0.13.6", [("0.13.5", "breakfix")])
        files["pending"].write_text(json.dumps(
            {"version": "0.13.6", "class": "feature", "breaking": False}))
        with pytest.raises(lint.ReleaseLintError, match="retired"):
            lint.load_pending(files["pending"])

    def test_published_0134_feature_entry_is_history(self, tmp_path):
        """0.13.4 shipped as "feature"; a later release must still lint."""
        files = write_tree(tmp_path, "0.13.6", [
            ("0.13.6", "breakfix"), ("0.13.5", "breakfix"), ("0.13.4", "feature")])
        plan = lint.plan_release("v0.13.6", files["releases"], files["pyproject"],
                                 files["pending"])
        assert plan.release_class == "breakfix"

    def test_historical_feature_entries_still_parse(self, tmp_path):
        files = write_tree(tmp_path, "0.13.1", [
            ("0.13.1", "breakfix"), ("0.13.0", "feature", True), ("0.10.0", "feature")])
        plan = lint.plan_release("v0.13.1", files["releases"], files["pyproject"],
                                 files["pending"])
        assert plan.release_class == "breakfix"
        loaded = _catalog().load_releases(files["releases"])
        assert [r["class"] for r in loaded] == ["breakfix", "feature", "feature"]

    def test_real_releases_json_passes(self):
        releases = lint._load_releases(lint.RELEASES_JSON)
        assert any(r["class"] == "feature" for r in releases)  # history kept

    def test_verify_refuses_feature_class(self, tmp_path):
        view = tmp_path / "view.json"
        view.write_text(json.dumps({"name": "v0.13.6", "body": "", "isPrerelease": False}))
        import subprocess
        import sys
        proc = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "release-lint.py"), "verify",
             "--release-json", str(view), "--class", "feature", "--breaking", "false",
             "--prerelease", "false"], capture_output=True, text=True, check=False)
        assert proc.returncode != 0 and "invalid choice" in proc.stderr


class TestOwnerWording:
    @pytest.mark.parametrize("cls,breaking,want", [
        ("breakfix", False, "non-breaking"), ("security", False, "security"),
        ("breakfix", True, "breaking"), ("security", True, "breaking"),
    ])
    def test_owner_class(self, cls, breaking, want):
        assert lint.owner_class(cls, breaking) == want

    def test_preambles_use_owner_words(self):
        assert "Non-breaking release" in lint.PREAMBLE["breakfix"]
        assert "Security release" in lint.PREAMBLE["security"]
        assert "Breaking release" in lint.BREAKING_PREAMBLE
        assert "feature" not in lint.PREAMBLE

    def test_candidate_preamble_names_owner_class(self, tmp_path):
        files = write_tree(tmp_path, "0.14.0", [("0.13.5", "breakfix")])
        files["pending"].write_text(json.dumps(
            {"version": "0.14.0", "class": "breakfix", "breaking": True}))
        files["pyproject"].write_text('[project]\nname = "b"\nversion = "0.14.0rc1"\n')
        plan = lint.plan_release("v0.14.0-rc.1", files["releases"], files["pyproject"],
                                 files["pending"])
        assert "(a breaking release)" in plan.notes

    def test_box_class_words(self):
        assert CLASS_WORD == {"security": "Security", "breakfix": "Non-breaking"}

    def test_blocked_breaking_release_word(self):
        blocked = {"version": "0.14.0", "url": "u", "class": "breakfix",
                   "reason": {"breaking_release": "0.14.0"}}
        title, _ = alert_text(blocked, "0.13.5")
        assert title.startswith("Breaking release 0.14.0")
