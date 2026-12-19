# SPDX-License-Identifier: Apache-2.0
"""Upgrade notes from 0.12.2 on: a directory per release, upgrade-notes/
<X.Y.Z>/, with release.json and one <id>.json per note, so pull requests that
each add a note never touch the same file. compile_notes assembles them into
the same upgrade-notes.json a single entry file gives (boxmunge.upgrade_notes),
and scripts/new-upgrade-note.py adds one."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

import pytest

from boxmunge import upgrade_notes as un
from boxmunge.upgrade_notes import NotesError, compile_notes, dump_notes, load_release_dir

REPO = Path(__file__).resolve().parents[1]
RELEASES_JSON = REPO / "services" / "version-check" / "releases.json"
FLOOR = BRIDGE = "0.11.8"
RELEASES = {"releases": [{"version": v, "class": "feature", "breaking": False}
                         for v in ("0.11.8", "0.12.2")]}


def _raw(entry_id: str, **over) -> dict:
    raw = {"id": entry_id, "scope": "box", "when": "before", "kind": "required",
           "title": "Free some disk", "change": "Remove old images.", "verify": "df -h",
           "files": [], "superseded_by": None, "refs": ["#338"]}
    raw.update(over)
    return raw


def _flat(notes: Path, version: str, *entries: dict) -> None:
    notes.mkdir(parents=True, exist_ok=True)
    (notes / f"{version}.json").write_text(json.dumps(
        {"version": version, "no_project_action": not entries, "entries": list(entries)}))


def _dir(notes: Path, version: str, *entries: dict, no_action: bool = False,
         names: list[str] | None = None) -> Path:
    d = notes / version
    d.mkdir(parents=True)
    (d / "release.json").write_text(json.dumps({"version": version,
                                                "no_project_action": no_action}))
    for i, raw in enumerate(entries):
        (d / (names[i] if names else f"{raw['id']}.json")).write_text(json.dumps(raw))
    return d


@pytest.fixture
def notes(tmp_path: Path) -> Path:
    d = tmp_path / "upgrade-notes"
    _flat(d, "0.11.8")
    return d


class TestReleaseDir:
    def test_reads_a_directory(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-b"), _raw("0.12.2-a"))
        f = load_release_dir(d)
        assert (f.version, f.no_project_action, f.source) == ("0.12.2", False,
                                                              "upgrade-notes/0.12.2/")
        assert [e.id for e in f.entries] == ["0.12.2-a", "0.12.2-b"]

    def test_a_release_in_progress_may_have_no_entries_yet(self, notes):
        assert load_release_dir(_dir(notes, "0.12.2")).entries == ()

    def test_refuses_a_file_named_other_than_its_id(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"), names=["0.12.2-b.json"])
        with pytest.raises(NotesError, match=r"0\.12\.2/0\.12\.2-b\.json: .*0\.12\.2-a\.json"):
            load_release_dir(d)

    def test_two_files_cannot_hold_the_same_id(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"), _raw("0.12.2-a"),
                 names=["0.12.2-a.json", "0.12.2-a-copy.json"])
        with pytest.raises(NotesError, match="named after its id"):
            load_release_dir(d)

    @pytest.mark.parametrize("mutate,match", [
        (lambda m: m.update(version="0.12.3"), "version"),
        (lambda m: m.update(no_project_action="no"), "no_project_action"),
        (lambda m: m.update(entries=[]), "unknown key"),
        (lambda m: m.pop("no_project_action"), "missing no_project_action"),
    ])
    def test_refuses_a_bad_release_json(self, notes, mutate, match):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"))
        meta = json.loads((d / "release.json").read_text())
        mutate(meta)
        (d / "release.json").write_text(json.dumps(meta))
        with pytest.raises(NotesError, match=match) as e:
            load_release_dir(d)
        assert "upgrade-notes/0.12.2/release.json" in str(e.value)

    def test_refuses_a_directory_without_release_json(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"))
        (d / "release.json").unlink()
        with pytest.raises(NotesError, match="release.json: missing"):
            load_release_dir(d)

    @pytest.mark.parametrize("name", ["notes.txt", "0.12.2-a.yml", "sub"])
    def test_refuses_anything_but_entry_files(self, notes, name):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"))
        (d / name).mkdir() if name == "sub" else (d / name).write_text("x")
        with pytest.raises(NotesError, match=f"0.12.2/{name}: .*holds only"):
            load_release_dir(d)

    def test_refuses_entries_when_no_project_action(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"), no_action=True)
        with pytest.raises(NotesError, match="no_project_action is true"):
            load_release_dir(d)

    @pytest.mark.parametrize("field,value", [("title", "x" * 101), ("change", "x" * 1001),
                                             ("kind", "maybe"), ("extra", 1)])
    def test_entry_files_keep_the_entry_rules(self, notes, field, value):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a", **{field: value}))
        with pytest.raises(NotesError, match=rf"0\.12\.2/0\.12\.2-a\.json.*{field}"):
            load_release_dir(d)

    def test_refuses_an_entry_for_another_release(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.1-a"))
        with pytest.raises(NotesError, match="must be 0.12.2-<slug>"):
            load_release_dir(d)


class TestNotesDir:
    def test_refuses_a_file_and_a_directory_for_one_release(self, notes):
        _flat(notes, "0.12.2", _raw("0.12.2-a"))
        _dir(notes, "0.12.2", _raw("0.12.2-b"))
        with pytest.raises(NotesError, match=r"upgrade-notes/0\.12\.2/? and "
                                             r"upgrade-notes/0\.12\.2.* both hold"):
            un.load_notes_dir(notes)

    def test_refuses_symbolic_links(self, notes, tmp_path):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"))
        outside = tmp_path / "elsewhere.json"
        outside.write_text(json.dumps(_raw("0.12.2-b")))
        (d / "0.12.2-b.json").symlink_to(outside)
        with pytest.raises(NotesError, match=r"0\.12\.2/0\.12\.2-b\.json: a symbolic link"):
            un.load_notes_dir(notes)
        (d / "0.12.2-b.json").unlink()
        (d / "release.json").rename(tmp_path / "meta.json")
        (d / "release.json").symlink_to(tmp_path / "meta.json")
        with pytest.raises(NotesError, match="release.json: a symbolic link"):
            un.load_notes_dir(notes)
        (notes / "0.12.2").rename(tmp_path / "real")
        (notes / "0.12.2").symlink_to(tmp_path / "real", target_is_directory=True)
        with pytest.raises(NotesError, match=r"upgrade-notes/0\.12\.2: a symbolic link"):
            un.load_notes_dir(notes)

    def test_a_gitkeep_is_the_only_dot_file_allowed(self, notes):
        d = _dir(notes, "0.12.2", _raw("0.12.2-a"))
        (d / ".gitkeep").write_text("")
        (notes / ".gitkeep").write_text("")
        assert [e.id for e in un.load_notes_dir(notes)["0.12.2"].entries] == ["0.12.2-a"]
        for where in (d, notes):
            (where / ".DS_Store").write_text("x")
            with pytest.raises(NotesError, match=r"\.DS_Store: a hidden file"):
                un.load_notes_dir(notes)
            (where / ".DS_Store").unlink()

    def test_refuses_a_stray_file(self, notes):
        (notes / "README").write_text("x")
        with pytest.raises(NotesError, match="upgrade-notes/README"):
            un.load_notes_dir(notes)

    def test_compiles_the_same_document_as_one_file(self, tmp_path):
        entries = (_raw("0.12.2-b", when="after"), _raw("0.12.2-a"))
        flat, split = tmp_path / "a" / "upgrade-notes", tmp_path / "b" / "upgrade-notes"
        for d in (flat, split):
            _flat(d, "0.11.8")
        _flat(flat, "0.12.2", *entries)
        _dir(split, "0.12.2", *entries)
        assert dump_notes(compile_notes(split, "0.12.2", RELEASES, FLOOR, BRIDGE)) == \
            dump_notes(compile_notes(flat, "0.12.2", RELEASES, FLOOR, BRIDGE))

    def test_a_shipped_release_needs_entries_or_no_project_action(self, notes):
        _dir(notes, "0.12.2")
        with pytest.raises(NotesError, match=r"0\.12\.2/: no entries.*no_project_action"):
            compile_notes(notes, "0.12.2", RELEASES, FLOOR, BRIDGE)
        (notes / "0.12.2" / "release.json").write_text(
            json.dumps({"version": "0.12.2", "no_project_action": True}))
        assert compile_notes(notes, "0.12.2", RELEASES, FLOOR, BRIDGE)["no_action"] == [
            "0.11.8", "0.12.2"]

    def test_a_later_release_in_progress_compiles(self, notes):
        _dir(notes, "0.12.2")
        assert compile_notes(notes, "0.11.8", RELEASES, FLOOR, BRIDGE)["entries"] == []

    def test_superseded_by_errors_name_the_directory(self, notes):
        _dir(notes, "0.12.2", _raw("0.12.2-a", superseded_by="0.12.3"))
        with pytest.raises(NotesError, match=r"upgrade-notes/0\.12\.2/ \(0\.12\.2-a\)"):
            compile_notes(notes, "0.12.2", RELEASES, FLOOR, BRIDGE)


def _script():
    spec = importlib.util.spec_from_file_location("new_upgrade_note",
                                                  REPO / "scripts" / "new-upgrade-note.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


new_note = _script()
SHIPPED = {"0.11.8", "0.12.1"}


def _args(slug: str, version: str | None = None, **over) -> argparse.Namespace:
    args = {"slug": slug, "scope": "project", "when": "before", "kind": "recommended",
            "title": "Pin the image", "change": "Set an exact tag.", "verify": "validate",
            "file": ["compose.yml"], "ref": ["#338"], "version": version}
    args.update(over)
    return argparse.Namespace(**args)


class TestNewUpgradeNote:
    def test_never_adds_to_a_shipped_release(self, notes):
        _dir(notes, "0.12.1", _raw("0.12.1-shipped"))
        with pytest.raises(NotesError, match="no release in progress"):
            new_note.add_note(notes, SHIPPED, _args("pin"))
        with pytest.raises(NotesError, match="0.12.1 has shipped"):
            new_note.add_note(notes, SHIPPED, _args("pin", "0.12.1"))

    def test_adds_a_note_to_the_newest_release_in_progress(self, notes):
        _dir(notes, "0.12.1", _raw("0.12.1-shipped"))
        _dir(notes, "0.12.2")
        _dir(notes, "0.12.10")
        path = new_note.add_note(notes, SHIPPED, _args("pin-image"))
        assert path == notes / "0.12.10" / "0.12.10-pin-image.json"
        assert [e.id for e in load_release_dir(path.parent).entries] == ["0.12.10-pin-image"]

    def test_creates_a_release_directory_identically_each_time(self, tmp_path, notes):
        new_note.add_note(notes, SHIPPED, _args("a", "0.12.2"))
        other = tmp_path / "other" / "upgrade-notes"
        _flat(other, "0.11.8")
        new_note.add_note(other, SHIPPED, _args("b", "0.12.2"))
        meta = (notes / "0.12.2" / "release.json").read_bytes()
        # Two pull requests that each create it add the same bytes: no conflict.
        assert meta == (other / "0.12.2" / "release.json").read_bytes()
        assert json.loads(meta) == {"version": "0.12.2", "no_project_action": False}

    @pytest.mark.parametrize("over,match", [
        ({"title": "x" * 101}, "title"), ({"file": []}, "files")])
    def test_removes_an_invalid_note_again(self, notes, over, match):
        with pytest.raises(NotesError, match=match):
            new_note.add_note(notes, SHIPPED, _args("pin", "0.12.2", **over))
        assert not (notes / "0.12.2").exists()

    @pytest.mark.parametrize("slug", ["../escape", "Pin", "a_b", ""])
    def test_refuses_a_bad_slug_before_writing(self, notes, slug):
        with pytest.raises(NotesError, match="slug"):
            new_note.add_note(notes, SHIPPED, _args(slug, "0.12.2"))
        assert sorted(p.name for p in notes.iterdir()) == ["0.11.8.json"]

    def test_refuses_an_existing_note_and_a_release_with_a_single_file(self, notes):
        new_note.add_note(notes, SHIPPED, _args("pin", "0.12.2"))
        with pytest.raises(NotesError, match="exists already"):
            new_note.add_note(notes, SHIPPED, _args("pin", "0.12.2"))
        _flat(notes, "0.12.3", _raw("0.12.3-old"))
        with pytest.raises(NotesError, match="both hold"):
            new_note.add_note(notes, SHIPPED, _args("pin", "0.12.3"))
        assert not (notes / "0.12.3").exists()

    def test_main_prints_errors(self, notes, capsys):
        assert new_note.main(["Bad", "--scope", "box", "--when", "after", "--kind", "fact",
                              "--title", "t", "--change", "c", "--verify", "v",
                              "--notes-dir", str(notes), "--releases", str(RELEASES_JSON)]) == 1
        assert capsys.readouterr().err.startswith("ERROR: slug 'Bad'")


    @pytest.mark.parametrize("content", [None, "{", '{"releases": [{"v": 1}]}',
                                         '{"releases": [{"version": "latest"}]}'])
    def test_main_explains_an_unreadable_releases_json(self, notes, tmp_path, capsys,
                                                         content):
        releases = tmp_path / "releases.json"
        if content is not None:
            releases.write_text(content)
        assert new_note.main(["pin", "--scope", "box", "--when", "after", "--kind", "fact",
                              "--title", "t", "--change", "c", "--verify", "v",
                              "--version", "0.12.2", "--notes-dir", str(notes),
                              "--releases", str(releases)]) == 1
        assert capsys.readouterr().err.startswith("ERROR: ")
        assert not (notes / "0.12.2").exists()

    def test_a_failed_write_is_rolled_back(self, notes, monkeypatch):
        real = new_note._write

        def failing(path, doc):
            if path.name != "release.json":
                raise OSError(28, "No space left on device")
            real(path, doc)
        monkeypatch.setattr(new_note, "_write", failing)
        with pytest.raises(NotesError, match="cannot write .*No space left"):
            new_note.add_note(notes, SHIPPED, _args("pin", "0.12.2"))
        assert sorted(p.name for p in notes.iterdir()) == ["0.11.8.json"]


def test_dashboard_candidate_grant_note():
    release = load_release_dir(REPO / "upgrade-notes" / "0.13.0")
    note = next((e for e in release.entries if e.id == "0.13.0-dashboard-operate-grant"), None)
    assert note is not None
    assert (note.scope, note.when, note.kind) == ("box", "after", "fact")
    assert "release candidates" in note.change
    assert "shop" in note.change
    assert "if you did not choose" in note.change
    assert "sudo boxmunge-server plugin access remove dashboard --project PROJECT" in note.change
    assert "plugin grants dashboard" not in note.change   # the removed command


def test_project_plugin_consent_rollback_note():
    release = load_release_dir(REPO / "upgrade-notes" / "0.13.1")
    note = next(e for e in release.entries if e.id == "0.13.1-project-plugin-consent")
    assert (note.scope, note.when, note.kind) == ("project", "before", "fact")
    assert "0.12.9" in note.change and "0.13.0" in note.change
    assert "accept" in note.change and "ignore" in note.change
    assert "schema 3" in note.change
    assert "plugins:" in note.change
