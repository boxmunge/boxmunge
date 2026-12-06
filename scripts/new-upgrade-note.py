#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Add an upgrade note: upgrade-notes/<X.Y.Z>/<X.Y.Z>-<slug>.json.

  scripts/new-upgrade-note.py SLUG --scope box|project --when before|after
      --kind required|recommended|fact --title TEXT --change TEXT --verify TEXT
      [--file manifest.yml|compose.yml|Dockerfile]... [--ref #N]...
      [--version X.Y.Z]

The note goes to the release in progress: the newest directory in
upgrade-notes/ whose release is not in services/version-check/releases.json
yet, or --version's, created with its release.json if missing (always the
same bytes, so two pull requests that both create it merge cleanly). One
file per note, so pull requests that each add one never conflict. The notes
are validated with the new one in them (as compile_notes reads them); an
invalid note is removed again and the error printed. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from boxmunge import upgrade_notes as un  # noqa: E402


def _write(path: Path, doc: dict) -> None:
    path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")


def shipped_releases(releases_json: Path) -> set[str]:
    """The versions releases.json lists: the releases that have shipped."""
    try:
        rows = json.loads(releases_json.read_text(encoding="utf-8"))["releases"]
        versions = {row["version"] for row in rows}
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise un.NotesError(f"{releases_json}: cannot read the shipped releases "
                            f"({type(e).__name__}: {e})") from e
    for v in versions:
        un.version_key(v)
    return versions


def add_note(notes_dir: Path, shipped: set[str], args: argparse.Namespace) -> Path:
    if not re.fullmatch(un.SLUG, args.slug):
        raise un.NotesError(f"slug {args.slug!r}: lowercase letters, digits and hyphens only")
    releases = un.load_notes_dir(notes_dir)  # refuse to add to notes that are invalid already
    in_progress = [v for v in releases if (notes_dir / v).is_dir() and v not in shipped]
    version = args.version or max(in_progress, key=un.version_key, default=None)
    if version is None:
        raise un.NotesError(f"{notes_dir}: no release in progress (every <X.Y.Z>/ directory "
                            f"has shipped); pass --version for the next release")
    un.version_key(version)
    if version in shipped:
        raise un.NotesError(f"{version} has shipped; a note goes to the next release")
    release_dir = notes_dir / version
    path = release_dir / f"{version}-{args.slug}.json"
    if path.exists():
        raise un.NotesError(f"{path} exists already")
    made: list[Path] = []  # what this run created, removed again on any failure
    try:
        if not release_dir.is_dir():
            release_dir.mkdir()
            made.append(release_dir)
            made.append(release_dir / un.META)
            _write(release_dir / un.META, {"version": version, "no_project_action": False})
        made.append(path)
        _write(path, {"id": f"{version}-{args.slug}", "scope": args.scope, "when": args.when,
                      "kind": args.kind, "title": args.title, "change": args.change,
                      "verify": args.verify, "files": args.file, "superseded_by": None,
                      "refs": args.ref})
        un.load_notes_dir(notes_dir)
    except (OSError, un.NotesError) as e:
        for made_path in reversed(made):
            if made_path.is_dir():
                made_path.rmdir()
            else:
                made_path.unlink(missing_ok=True)
        if isinstance(e, OSError):
            raise un.NotesError(f"cannot write {path}: {e}") from e
        raise
    return path


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("slug", help="lowercase letters, digits and hyphens")
    parser.add_argument("--scope", required=True, choices=un.SCOPES)
    parser.add_argument("--when", required=True, choices=un.WHENS)
    parser.add_argument("--kind", required=True, choices=un.KINDS)
    parser.add_argument("--title", required=True)
    parser.add_argument("--change", required=True)
    parser.add_argument("--verify", required=True)
    parser.add_argument("--file", action="append", default=[], choices=un.FILES)
    parser.add_argument("--ref", action="append", default=[], help="a PR or issue, like #231")
    parser.add_argument("--version", help="the release (default: the newest directory)")
    parser.add_argument("--notes-dir", type=Path, default=REPO / "upgrade-notes")
    parser.add_argument("--releases", type=Path,
                        default=REPO / "services" / "version-check" / "releases.json")
    args = parser.parse_args(argv)
    try:
        path = add_note(args.notes_dir, shipped_releases(args.releases), args)
    except (un.NotesError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
