# SPDX-License-Identifier: Apache-2.0
"""Upgrade notes as data: what each release asks of projects and boxes.

Every release from FIRST_NOTES_RELEASE has its notes in the repository:
releases up to 0.12.1 as one entry file, upgrade-notes/<X.Y.Z>.json; later
ones as a directory, upgrade-notes/<X.Y.Z>/, holding release.json (version
and no_project_action) and one <id>.json per entry, so pull requests that
each add a note never touch the same file. The release workflow compiles
both (compile_notes, through scripts/release-lint.py) into
upgrade-notes.json, a release asset listed in the cosign-signed SHA256SUMS. On a box,
`upgrade-howto` reads the verified bytes (parse_notes) and picks the entries
between the box's release and the target (select).

Entry files are authored, so reading one is strict: an unknown key is a typo
and refused. The compiled document is read by older releases, so parse_notes
ignores keys it does not know: a later release may add keys within format 1.
A new scope, when, kind or class value, or a key whose meaning changes,
needs FORMAT 2, and every value this module does not know fails closed.

A release candidate X.Y.Z-rc.N has no entry file and is never in
releases.json: its notes are those of X.Y.Z, the release it is for, and its
compiled document names the candidate as its release, with the candidate in
X.Y.Z's place in the releases table (X.Y.Z itself is not out yet). The
upgrade shim's gate reads that table for the candidate, so a candidate of a
breaking release is gated as the release would be.

Stdlib only, importing nothing from boxmunge but release_version (stdlib
only too): release-lint imports this before any dependency is installed.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from boxmunge.release_version import ReleaseVersionError, final as _final_of

FORMAT = 1
FIRST_NOTES_RELEASE = "0.11.8"
SCOPES = ("box", "project")
WHENS = ("before", "after")
KINDS = ("required", "recommended", "fact")
FILES = ("manifest.yml", "compose.yml", "Dockerfile")
CLASSES = ("feature", "breakfix", "security")  # wire values; feature is historical
# The upgrade shim's NOTES_MAX_BYTES: every box refuses a larger document.
MAX_BYTES = 1_048_576
TEXT_LIMITS = {"title": 100, "change": 1000, "verify": 500}

FILE_KEYS = ("version", "no_project_action", "entries")
META = "release.json"  # a release directory's own file; every other one is an entry
META_KEYS = ("version", "no_project_action")
KEEP = (".gitkeep",)  # the only dot file a notes directory may hold
ENTRY_KEYS = ("id", "scope", "when", "kind", "title", "change", "verify", "files",
              "superseded_by", "refs")
DOC_KEYS = ("format", "release", "floor", "bridge", "releases", "no_action", "entries")
COMPILED = "upgrade-notes.json"

_VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})")
SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"  # an id is <X.Y.Z>-<slug>
_REF_RE = re.compile(r"#[1-9][0-9]{0,6}")


class NotesError(ValueError):
    """An entry file or a compiled upgrade-notes.json is invalid."""


@dataclass(frozen=True)
class Entry:
    introduced: str
    id: str
    scope: str
    when: str
    kind: str
    title: str
    change: str
    verify: str
    files: tuple[str, ...]
    superseded_by: str | None
    refs: tuple[str, ...]


@dataclass(frozen=True)
class ReleaseInfo:
    release_class: str
    breaking: bool


@dataclass(frozen=True)
class Notes:
    release: str
    floor: str
    bridge: str
    releases: dict[str, ReleaseInfo]
    no_action: tuple[str, ...]
    entries: tuple[Entry, ...]


@dataclass(frozen=True)
class EntryFile:
    """One release's notes, from its entry file or its directory (`source`,
    as errors name it)."""
    version: str
    no_project_action: bool
    entries: tuple[Entry, ...]
    source: str


@dataclass(frozen=True)
class Guide:
    installed: str
    target: str
    below_floor: bool
    floor: str
    bridge: str
    box_before: tuple[Entry, ...]
    project_before: tuple[Entry, ...]
    project_after: tuple[Entry, ...]
    box_after: tuple[Entry, ...]
    no_action: tuple[str, ...]


def _show(value: object) -> str:
    """A value quoted for an error message: escaped, and bounded."""
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def version_key(v: object) -> tuple[int, int, int]:
    """X.Y.Z as numbers to compare. Anything else (a v prefix, a pre-release,
    a build, leading zeros) is refused."""
    if not isinstance(v, str) or not _VERSION_RE.fullmatch(v):
        raise NotesError(f"{_show(v)} is not a version X.Y.Z")
    major, minor, patch = (int(n) for n in v.split("."))
    return major, minor, patch


def _version(value: object, where: str) -> str:
    try:
        version_key(value)
    except NotesError as e:
        raise NotesError(f"{where}: {e}") from None
    return value  # type: ignore[return-value]


def release_final(value: object, where: str) -> str:
    """The X.Y.Z whose notes a release has: X.Y.Z itself, or the release a
    candidate X.Y.Z-rc.N is for. Anything else is refused."""
    try:
        return _final_of(value)
    except ReleaseVersionError as e:
        raise NotesError(f"{where}: {e}") from None


def _keys(raw: dict, expected: tuple[str, ...], where: str, *, strict: bool) -> None:
    missing = [k for k in expected if k not in raw]
    if missing:
        raise NotesError(f"{where}: missing {', '.join(missing)}")
    unknown = sorted(k for k in raw if k not in expected)
    if strict and unknown:
        raise NotesError(f"{where}: unknown key {', '.join(map(_show, unknown))} "
                         f"(the keys are {', '.join(expected)})")


def _choice(raw: dict, field: str, allowed: tuple[str, ...], where: str) -> str:
    value = raw[field]
    if value not in allowed or not isinstance(value, str):
        raise NotesError(f"{where}: {field} {_show(value)} must be one of {', '.join(allowed)}")
    return value


def _text(raw: dict, field: str, where: str) -> str:
    value, limit = raw[field], TEXT_LIMITS[field]
    if not isinstance(value, str) or not value:
        raise NotesError(f"{where}: {field} must be non-empty text")
    if len(value) > limit:
        raise NotesError(f"{where}: {field} is {len(value)} characters; the limit is {limit}")
    newline_ok = field != "title"
    bad = next((c for c in value if not (c.isprintable() or (newline_ok and c == "\n"))),
               None)
    if bad is not None:
        allowed = "printable characters" + ("" if not newline_ok else " and newlines")
        raise NotesError(f"{where}: {field} holds {_show(bad)}; only {allowed} are allowed")
    return value


def _string_list(raw: dict, field: str, where: str) -> list[str]:
    value = raw[field]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise NotesError(f"{where}: {field} must be a list of strings")
    if len(set(value)) != len(value):
        raise NotesError(f"{where}: {field} lists a name twice")
    return value


def _files(raw: dict, scope: str, where: str) -> tuple[str, ...]:
    files = _string_list(raw, "files", where)
    unknown = [f for f in files if f not in FILES]
    if unknown:
        raise NotesError(f"{where}: files {_show(unknown)}: only {', '.join(FILES)}")
    if scope == "project" and not files:
        raise NotesError(f"{where}: files must name the project files to check "
                         f"({', '.join(FILES)}) for a project entry")
    if scope == "box" and files:
        raise NotesError(f"{where}: files must be [] for a box entry")
    return tuple(f for f in FILES if f in files)


def _refs(raw: dict, where: str) -> tuple[str, ...]:
    refs = _string_list(raw, "refs", where)
    bad = [r for r in refs if not _REF_RE.fullmatch(r)]
    if bad:
        raise NotesError(f"{where}: refs {_show(bad)}: each must be a PR or issue, like #231")
    return tuple(refs)


def _entry(raw: object, introduced: str, where: str, *, strict: bool) -> Entry:
    if not isinstance(raw, dict):
        raise NotesError(f"{where}: an entry must be an object")
    entry_id = raw.get("id")
    if not isinstance(entry_id, str) or not re.fullmatch(re.escape(introduced) + "-" + SLUG,
                                                         entry_id):
        raise NotesError(f"{where}: id {_show(entry_id)} must be {introduced}-<slug>, the "
                         f"slug in lowercase letters, digits and hyphens")
    where = f"{where} ({entry_id})"
    _keys(raw, ENTRY_KEYS, where, strict=strict)
    scope = _choice(raw, "scope", SCOPES, where)
    superseded_by = raw["superseded_by"]
    if superseded_by is not None:
        _version(superseded_by, f"{where}: superseded_by")
        if version_key(superseded_by) <= version_key(introduced):
            raise NotesError(f"{where}: superseded_by {superseded_by} must be a release "
                             f"later than {introduced}, or null")
    return Entry(introduced=introduced, id=entry_id, scope=scope,
                 when=_choice(raw, "when", WHENS, where),
                 kind=_choice(raw, "kind", KINDS, where),
                 title=_text(raw, "title", where), change=_text(raw, "change", where),
                 verify=_text(raw, "verify", where), files=_files(raw, scope, where),
                 superseded_by=superseded_by, refs=_refs(raw, where))


def _unique_ids(entries: tuple[Entry, ...], where: str) -> None:
    seen: set[str] = set()
    for entry in entries:
        if entry.id in seen:
            raise NotesError(f"{where}: duplicate id {entry.id}")
        seen.add(entry.id)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    doc: dict = {}
    for key, value in pairs:
        if key in doc:
            raise NotesError(f"duplicate key {_show(key)}")
        doc[key] = value
    return doc


def _read_json(path: Path, where: str) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    except (OSError, ValueError) as e:  # JSONDecodeError and NotesError are ValueErrors
        raise NotesError(f"{where}: not readable JSON: {e}") from e


def _no_action(value: object, where: str) -> bool:
    if not isinstance(value, bool):
        raise NotesError(f"{where}: no_project_action must be true or false")
    return value


def load_entry_file(path: Path) -> EntryFile:
    """One release's entry file, validated. Every error names the file, and
    the entry id and field where there is one."""
    where = f"{path.parent.name}/{path.name}"
    stem = path.name.removesuffix(".json")
    if stem == path.name:
        raise NotesError(f"{where}: an entry file is named <X.Y.Z>.json")
    version = _version(stem, f"{where}: the file name")
    doc = _read_json(path, where)
    if not isinstance(doc, dict):
        raise NotesError(f"{where}: must be a JSON object with {', '.join(FILE_KEYS)}")
    _keys(doc, FILE_KEYS, where, strict=True)
    if doc["version"] != version:
        raise NotesError(f"{where}: version {_show(doc['version'])} must match the file "
                         f"name, {version}")
    no_action, raw_entries = _no_action(doc["no_project_action"], where), doc["entries"]
    if not isinstance(raw_entries, list):
        raise NotesError(f"{where}: entries must be a list")
    if no_action and raw_entries:
        raise NotesError(f"{where}: no_project_action is true, so entries must be []; set "
                         f"it to false to publish these entries")
    if not no_action and not raw_entries:
        raise NotesError(f"{where}: entries is empty; add what {version} asks of projects "
                         f"and boxes, or set \"no_project_action\": true if it asks nothing")
    entries = tuple(_entry(raw, version, f"{where}: entries[{i}]", strict=True)
                    for i, raw in enumerate(raw_entries))
    _unique_ids(entries, where)
    return EntryFile(version, no_action, entries, where)


def _children(path: Path, where: str) -> list[Path]:
    """What a notes directory holds, sorted: never a symbolic link (a note
    must be what git tracks there), nor a dot file but a .gitkeep."""
    children = []
    for child in sorted(path.iterdir()):
        if child.name in KEEP:
            continue
        if child.is_symlink():
            raise NotesError(f"{where}{child.name}: a symbolic link; notes are plain files")
        if child.name.startswith("."):
            raise NotesError(f"{where}{child.name}: a hidden file has no place in {where} "
                             f"(only {', '.join(KEEP)} is allowed); remove it")
        children.append(child)
    return children


def load_release_dir(path: Path) -> EntryFile:
    """One release's directory, validated: META, {"version": "X.Y.Z",
    "no_project_action": false}, and one entry object per <id>.json. A
    release still in progress may have no entries yet; compile_notes
    refuses that of a release it ships."""
    where = f"{path.parent.name}/{path.name}/"
    version = _version(path.name, f"{where}: the directory name")
    meta_where = where + META
    children = _children(path, where)
    if path / META not in children or not (path / META).is_file():
        raise NotesError(f"{meta_where}: missing; write {{\"version\": \"{version}\", "
                         f"\"no_project_action\": false}} (scripts/new-upgrade-note.py does)")
    meta = _read_json(path / META, meta_where)
    if not isinstance(meta, dict):
        raise NotesError(f"{meta_where}: must be a JSON object with {', '.join(META_KEYS)}")
    _keys(meta, META_KEYS, meta_where, strict=True)
    if meta["version"] != version:
        raise NotesError(f"{meta_where}: version {_show(meta['version'])} must match the "
                         f"directory name, {version}")
    no_action = _no_action(meta["no_project_action"], meta_where)
    entries = []
    for child in children:
        if child.name == META:
            continue
        child_where = where + child.name
        if not child.is_file() or child.suffix != ".json":
            raise NotesError(f"{child_where}: {where} holds only {META} and one <id>.json "
                             f"per entry")
        entry = _entry(_read_json(child, child_where), version, child_where, strict=True)
        if child.name != f"{entry.id}.json":
            raise NotesError(f"{child_where}: holds the entry {entry.id}; an entry file is "
                             f"named after its id, {entry.id}.json")
        entries.append(entry)
    if no_action and entries:
        raise NotesError(f"{meta_where}: no_project_action is true, so {where} must hold no "
                         f"entries; set it to false to publish them")
    _unique_ids(tuple(entries), where)
    return EntryFile(version, no_action, tuple(entries), where)


def load_notes_dir(notes_dir: Path) -> dict[str, EntryFile]:
    """Every release's notes in an upgrade-notes directory, by version: its
    <X.Y.Z>.json files and <X.Y.Z>/ directories, never both for a release."""
    if not notes_dir.is_dir():
        raise NotesError(f"{notes_dir}: no upgrade-notes directory")
    releases: dict[str, EntryFile] = {}
    for child in _children(notes_dir, f"{notes_dir.name}/"):
        if child.is_dir():
            notes = load_release_dir(child)
        elif child.suffix == ".json":
            notes = load_entry_file(child)
        else:
            raise NotesError(f"{notes_dir.name}/{child.name}: {notes_dir.name}/ holds only "
                             f"<X.Y.Z>.json files and <X.Y.Z>/ directories")
        if notes.version in releases:
            raise NotesError(f"{releases[notes.version].source} and {notes.source} both hold "
                             f"the notes of {notes.version}; keep one")
        releases[notes.version] = notes
    return releases


def _release_info(raw: object, where: str) -> ReleaseInfo:
    if not isinstance(raw, dict):
        raise NotesError(f"{where}: must be an object with class and breaking")
    cls, breaking = raw.get("class"), raw.get("breaking")
    if cls not in CLASSES or not isinstance(cls, str):
        raise NotesError(f"{where}: class {_show(cls)} must be one of {', '.join(CLASSES)}")
    if not isinstance(breaking, bool):
        raise NotesError(f"{where}: breaking must be true or false")
    return ReleaseInfo(cls, breaking)


def _listed_releases(releases_doc: object) -> dict[str, ReleaseInfo]:
    """releases.json's entries by version."""
    rows = releases_doc.get("releases") if isinstance(releases_doc, dict) else None
    if not isinstance(rows, list):
        raise NotesError("releases.json: must be an object with a 'releases' list")
    listed: dict[str, ReleaseInfo] = {}
    for i, row in enumerate(rows):
        where = f"releases.json: releases[{i}]"
        version = _version(row.get("version") if isinstance(row, dict) else None, where)
        if version in listed:
            raise NotesError(f"{where}: duplicate version {version}")
        listed[version] = _release_info(row, f"{where} ({version})")
    return listed


def _check_bounds(floor: str, bridge: str, release: str, where: str) -> None:
    _version(floor, f"{where}floor")
    _version(bridge, f"{where}bridge")
    if not version_key(floor) <= version_key(bridge) <= version_key(release):
        raise NotesError(f"{where}floor {floor}, bridge {bridge} and release {release} "
                         f"must be in that order")


def _entry_doc(entry: Entry) -> dict:
    return {"introduced": entry.introduced, "id": entry.id, "scope": entry.scope,
            "when": entry.when, "kind": entry.kind, "title": entry.title,
            "change": entry.change, "verify": entry.verify, "files": list(entry.files),
            "superseded_by": entry.superseded_by, "refs": list(entry.refs)}


def _ordered(entries) -> tuple[Entry, ...]:
    return tuple(sorted(entries, key=lambda e: (version_key(e.introduced), e.id)))


def _release_table(listed: dict[str, ReleaseInfo], release: str, final: str,
                   floor: str) -> dict[str, dict]:
    """The compiled releases table: every listed release from the floor up
    to `final`, with a candidate `release` in its final's place."""
    rows = {v: listed[v] for v in sorted(listed, key=version_key)
            if version_key(floor) <= version_key(v) <= version_key(final)}
    rows[release] = rows.pop(final)
    return {v: {"class": info.release_class, "breaking": info.breaking}
            for v, info in rows.items()}


def compile_notes(notes_dir: Path, release: str, releases_doc: dict, floor: str,
                  bridge: str) -> dict:
    """The upgrade-notes.json document for `release`: every entry file up to
    it, and the class and breaking flag of every release from the floor.
    Every file in the directory is validated, later ones included. A
    candidate's notes are those of the release it is for."""
    final = release_final(release, "release")
    _check_bounds(floor, bridge, final, "")
    listed = _listed_releases(releases_doc)
    if final not in listed:
        raise NotesError(f"{final} is not listed in releases.json; add it with its "
                         f"class and breaking flag")
    files = load_notes_dir(notes_dir)
    top = version_key(final)
    shipped = {v: f for v, f in files.items() if version_key(v) <= top}
    for version in sorted(shipped, key=version_key):
        f = shipped[version]
        if version not in listed:
            raise NotesError(f"{f.source}: {version} is not listed in releases.json; list "
                             f"the release, or remove its notes")
        if not f.no_project_action and not f.entries:
            raise NotesError(f"{f.source}: no entries; add what {version} asks of projects "
                             f"and boxes (scripts/new-upgrade-note.py), or set "
                             f"\"no_project_action\": true in {f.source}{META} if it asks "
                             f"nothing")
    first = version_key(FIRST_NOTES_RELEASE)
    for version in sorted(listed, key=version_key):
        if first <= version_key(version) <= top and version not in files:
            raise NotesError(
                f"no upgrade-notes/{version}/ (looked in {notes_dir}): every release from "
                f"{FIRST_NOTES_RELEASE} has notes. Add {version}/{META}, {{\"version\": "
                f"\"{version}\", \"no_project_action\": false}}, and an <id>.json per "
                f"entry {version} asks of projects and boxes (scripts/new-upgrade-note.py); "
                f"if it asks nothing, set no_project_action to true")
    entries = _ordered(e for f in shipped.values() for e in f.entries)
    for e in entries:
        if e.superseded_by is None:
            continue
        where = f"{files[e.introduced].source} ({e.id})"
        if version_key(e.superseded_by) > top:
            raise NotesError(f"{where}: superseded_by {e.superseded_by} is later than the "
                             f"release being built, {final}; set it in the release that "
                             f"supersedes the entry")
        if e.superseded_by not in listed:
            raise NotesError(f"{where}: superseded_by {e.superseded_by} is not listed in "
                             f"releases.json")
    doc = {"format": FORMAT, "release": release, "floor": floor, "bridge": bridge,
           "releases": _release_table(listed, release, final, floor),
           "no_action": [v for v in sorted(shipped, key=version_key)
                         if shipped[v].no_project_action],
           "entries": [_entry_doc(e) for e in entries]}
    parse_notes(doc)  # what a box reads back; a failure here is a bug in this module
    return doc


def dump_notes(doc: dict) -> bytes:
    """The bytes a release publishes: ASCII JSON, refused over MAX_BYTES."""
    data = (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    if len(data) > MAX_BYTES:
        raise NotesError(f"{COMPILED} would be {len(data)} bytes; boxes refuse more than "
                         f"{MAX_BYTES}. Mark superseded entries, or shorten them")
    return data


def _string_versions(value: object, final: str, where: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise NotesError(f"{where} must be a list of versions")
    for v in value:
        if version_key(_version(v, where)) > version_key(final):
            raise NotesError(f"{where}: {v} is later than the release {final}")
    return tuple(value)


def _compiled_entry(raw: object, final: str, where: str) -> Entry:
    if not isinstance(raw, dict):
        raise NotesError(f"{where}: an entry must be an object")
    introduced = _version(raw.get("introduced"), f"{where}: introduced")
    if version_key(introduced) > version_key(final):
        raise NotesError(f"{where}: introduced {introduced} is later than the release "
                         f"{final}")
    entry = _entry(raw, introduced, where, strict=False)
    if entry.superseded_by and version_key(entry.superseded_by) > version_key(final):
        raise NotesError(f"{where} ({entry.id}): superseded_by {entry.superseded_by} is "
                         f"later than the release {final}")
    return entry


def _table_version(v: object, release: str, final: str, where: str) -> str:
    """A key of the compiled releases table: X.Y.Z, before `final` when the
    release is a candidate (which stands in its final's place); or the
    candidate itself."""
    if v == release:
        return v
    _version(v, where)
    if release != final and version_key(v) >= version_key(final):
        raise NotesError(f"{where}: {v} is not before {final}, so it cannot be listed "
                         f"beside the candidate {release}")
    return v  # type: ignore[return-value]


def parse_notes(doc: object) -> Notes:
    """A compiled upgrade-notes.json (already parsed from JSON), validated.
    Keys it does not know are ignored; values it does not know are refused."""
    if not isinstance(doc, dict):
        raise NotesError(f"{COMPILED}: must be a JSON object")
    fmt = doc.get("format")
    if type(fmt) is not int or fmt != FORMAT:
        raise NotesError(f"{COMPILED}: format {_show(fmt)} is not {FORMAT}, the only "
                         f"format this release reads")
    _keys(doc, DOC_KEYS, COMPILED, strict=False)
    release = doc["release"]
    final = release_final(release, f"{COMPILED}: release")
    _check_bounds(doc["floor"], doc["bridge"], final, f"{COMPILED}: ")
    raw_releases = doc["releases"]
    if not isinstance(raw_releases, dict):
        raise NotesError(f"{COMPILED}: releases must be an object")
    releases = {_table_version(v, release, final, f"{COMPILED}: releases"):
                _release_info(info, f"{COMPILED}: releases[{v}]")
                for v, info in raw_releases.items()}
    if release not in releases:
        raise NotesError(f"{COMPILED}: releases does not list the release {release}")
    no_action = _string_versions(doc["no_action"], final, f"{COMPILED}: no_action")
    raw_entries = doc["entries"]
    if not isinstance(raw_entries, list):
        raise NotesError(f"{COMPILED}: entries must be a list")
    entries = tuple(_compiled_entry(raw, final, f"{COMPILED}: entries[{i}]")
                    for i, raw in enumerate(raw_entries))
    _unique_ids(entries, COMPILED)
    return Notes(release, doc["floor"], doc["bridge"], releases, no_action, entries)


def select(notes: Notes, installed: str) -> Guide:
    """The entries a box on `installed` is shown for an upgrade to
    notes.release: introduced after `installed`, up to the release (for a
    candidate, the release it is for), and not superseded. Below the floor,
    nothing: that box upgrades by hand first."""
    at, top = version_key(installed), version_key(release_final(notes.release, "release"))
    below = at < version_key(notes.floor)

    def in_range(version: str) -> bool:
        return not below and at < version_key(version) <= top

    shown = _ordered(e for e in notes.entries
                     if in_range(e.introduced) and e.superseded_by is None)

    def section(scope: str, when: str) -> tuple[Entry, ...]:
        return tuple(e for e in shown if e.scope == scope and e.when == when)

    return Guide(installed=installed, target=notes.release, below_floor=below,
                 floor=notes.floor, bridge=notes.bridge,
                 box_before=section("box", "before"),
                 project_before=section("project", "before"),
                 project_after=section("project", "after"),
                 box_after=section("box", "after"),
                 no_action=tuple(v for v in sorted(notes.no_action, key=version_key)
                                 if in_range(v)))
