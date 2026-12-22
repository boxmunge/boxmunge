#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release class gate for .github/workflows/release.yml.

Five subcommands, each exits 1 with an ERROR: line on any violation:

  check  --tag vX.Y.Z[-rc.N] --github-output FILE --notes-out FILE
         [--releases PATH] [--pending PATH] [--pyproject PATH] [--notes-dir PATH]
         [--floor-module PATH]
      Before building: the tag must be vX.Y.Z, or vX.Y.Z-rc.N for a release
      candidate, and match pyproject.toml's version (in PEP 440: X.Y.ZrcN for
      a candidate). A release X.Y.Z must be listed in
      services/version-check/releases.json with a valid class and `breaking`
      flag (validated by the service's own release_catalog rules), and must
      not be pending. A candidate takes the class and flag of the X.Y.Z it is
      for from pending-release.json at the repository root, which the
      version-check image never ships, and X.Y.Z must not be in releases.json
      yet: releases.json is what boxes are offered, so X.Y.Z enters it only
      with the release (and a candidate of a shipped release is refused). Its
      class must be breakfix (non-breaking, to owners) or security: `feature`
      is historical, refused for the release and for any releases.json entry
      after FEATURE_RETIRED_AFTER. A breaking
      release must be X.Y.0: breaking changes bump the minor version. The
      upgrade notes must compile for it (as `upgrade-notes` below): every
      release's notes in upgrade-notes/ are valid, and X.Y.Z has its own
      entries or says it asks nothing. Writes `class`,
      `breaking`, `prerelease` and `title` to the GitHub step output file and
      the release-notes preamble to --notes-out. The markers ([security] or
      [breakfix], and [breaking]) are generated from releases.json, so the
      notes cannot disagree with it.

  notes  --preamble FILE --generated-json FILE --out FILE
      Before creating the draft: writes the release notes, the preamble from
      `check` followed by GitHub's generated changelog (FILE is the answer of
      the releases/generate-notes API). The changelog quotes PR titles, so
      every class marker in it is neutralised first ("[held]" becomes
      "(held)"): a contributor's PR title can neither reclassify a release
      for boxes on the GitHub fallback nor trip `verify`.

  verify --release-json FILE --class CLASS --breaking true|false
         --prerelease true|false
      After creating the draft release, and again once it is published: FILE
      is `gh release view --json name,body,isPrerelease`. Boxes that fall
      back to the GitHub API classify a release, and decide whether it is
      breaking, by the markers in its title and notes, so the draft must read
      exactly as CLASS and BREAKING: this catches a wrong title or preamble,
      and any marker `notes` missed. Its GitHub pre-release flag must be
      PRERELEASE: set for a release candidate, which boxes on the GitHub
      fallback then never see, and clear for a release.

  audit --github-releases FILE [--releases PATH] [--held X.Y.Z ...]
      Maintenance check, run by hand: FILE is
      `gh api --paginate --slurp 'repos/boxmunge/boxmunge/releases?per_page=100'`.
      Every release in releases.json must be published on GitHub with text
      that reads as its class and breaking flag, so GitHub-fallback boxes
      select exactly as the version-check service does, and exactly the
      --held versions (the ones the service's circuit breaker holds; none
      by default) must carry [held] in their title. Edit the title of any
      release it reports.

  upgrade-notes --tag vX.Y.Z[-rc.N] --out FILE
         [--notes-dir PATH] [--releases PATH] [--pending PATH] [--floor-module PATH]
      In the publish job, before signing: compiles upgrade-notes/ (X.Y.Z.json up
      to 0.12.1, X.Y.Z/ with a file per note from 0.12.2), the
      class and breaking flag of every release from the upgrade floor, and
      UPGRADE_FLOOR and BRIDGE_RELEASE (src/boxmunge/upgrade_floor.py) into
      the upgrade-notes.json the release lists in its signed SHA256SUMS.
      Boxes compose `upgrade-howto` from it (src/boxmunge/upgrade_notes.py).
      A candidate's notes are those of the X.Y.Z it is for, with the
      candidate in X.Y.Z's place in the releases table.

  version [--pyproject PATH]
      Prints pyproject.toml's version as the release tag names it (semver).

src/boxmunge/upgrade_notes.py and src/boxmunge/release_version.py (the one
mapping between PEP 440 and semver) are imported from src/, which is put on
sys.path; both are stdlib only, as is the package's __init__.py.

The [held] marker is the GitHub twin of a circuit-breaker hold, for boxes
that cannot reach the service. Boxes read it from the title only (notes
quote contributors' PR titles), so only someone with write access to the
repository can set it, and verify refuses a draft carrying it anywhere: a
release is published unheld, and held afterwards by editing its title.

Stdlib only, so it runs before any dependency is installed.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from boxmunge import release_version, upgrade_notes  # noqa: E402

RELEASES_JSON = REPO / "services" / "version-check" / "releases.json"
# The release a candidate is for, until it ships: {"version", "class",
# "breaking"}. Outside services/version-check/, so no service build serves it.
PENDING_JSON = REPO / "pending-release.json"
PYPROJECT = REPO / "pyproject.toml"
CATALOG_MODULE = REPO / "services" / "version-check" / "release_catalog.py"
NOTES_DIR = REPO / "upgrade-notes"
FLOOR_MODULE = REPO / "src" / "boxmunge" / "upgrade_floor.py"

MARKERS = {"security": "[security]", "breakfix": "[breakfix]"}
BREAKING_MARKER = "[breaking]"
HELD_MARKER = "[held]"
# Any marker as a box would read it (case-insensitively), in quoted text.
_QUOTED_MARKER = re.compile(r"\[(security|breakfix|breaking|held)\]", re.IGNORECASE)
_REACH = ("Boxes on {major}.x apply it automatically when no breaking release "
          "lies between their version and this one")
# Owners see three kinds of release: non-breaking, breaking and security. On
# the wire (releases.json, GitHub markers, the shim's arguments) non-breaking
# is class `breakfix`, and breaking is the `breaking` flag on a breakfix or
# security release. Old boxes' shims refuse any other class name, so the wire
# values never change. `feature` is historical only (FEATURE_RETIRED_AFTER).
PREAMBLE = {
    "security": "[security] Security release: it installs promptly. " + _REACH + ".",
    "breakfix": ("[breakfix] Non-breaking release: it installs automatically, whether it "
                 "adds features or fixes things, and you shouldn't fall behind on it. "
                 + _REACH + ", unless boxmunge.yml sets auto_update.breakfix: false."),
}
# A breaking security release: the breaking preamble says what it needs.
SECURITY_BREAKING_PREAMBLE = "[security] Security release."
# 0.13.4 is the last release published as "feature" (before the classes change
# landed); entries up to it are history, anything later is refused.
FEATURE_RETIRED_AFTER = "0.13.4"
FEATURE_REFUSED = (
    "class \"feature\" is retired for new releases: a non-breaking release is "
    "\"class\": \"breakfix\", \"breaking\": false on the wire (it installs automatically, "
    "features included), and a breaking one is \"breakfix\" (or \"security\") with "
    "\"breaking\": true")
CANDIDATE_PREAMBLE = (
    "Release candidate {version} for {final} (a {owner_class} release). It is a GitHub "
    "pre-release, and never listed in releases.json: no box is offered it, by the "
    "version-check service or by the GitHub fallback, and auto-update never installs it. "
    "To try it, upgrade a test box deliberately: `upgrade --target {version}`. Boxes whose "
    "upgrade shim predates release candidates refuse its signature. A box on it moves to "
    "{final} with `upgrade --target {final}`, and back with the shim's rollback.")
BREAKING_PREAMBLE = (
    "[breaking] Breaking release: it changes operator workflows or can make existing "
    "projects fail. Boxes never install it, or any later release across it, "
    "automatically. Read these notes, make the changes they describe, then run `upgrade`.")


class ReleaseLintError(Exception):
    """The release must not be built or published."""


@dataclass(frozen=True)
class ReleasePlan:
    version: str
    release_class: str
    breaking: bool
    prerelease: bool
    title: str
    notes: str


def _catalog():
    spec = importlib.util.spec_from_file_location("release_catalog", CATALOG_MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _tag_version(tag: str) -> str:
    """The release a tag names: vX.Y.Z, or vX.Y.Z-rc.N for a candidate."""
    try:
        if not isinstance(tag, str) or not tag.startswith("v"):
            raise release_version.ReleaseVersionError("no v prefix")
        release_version.parse(tag[1:])
    except release_version.ReleaseVersionError:
        raise ReleaseLintError(f"tag {tag!r} is not vX.Y.Z or vX.Y.Z-rc.N") from None
    return tag[1:]


def pyproject_release(pyproject_path: Path) -> str:
    """pyproject.toml's version, in semver."""
    declared = tomllib.loads(Path(pyproject_path).read_text())["project"]["version"]
    try:
        return release_version.from_pep440(declared)
    except release_version.ReleaseVersionError as e:
        raise ReleaseLintError(f"pyproject.toml version: {e}") from None


def owner_class(release_class: str, breaking: bool) -> str:
    """The class owners are told: breaking, security or non-breaking."""
    if breaking:
        return "breaking"
    return "security" if release_class == "security" else "non-breaking"


def _refuse_feature(entry: dict, where: str) -> None:
    if entry["class"] == "feature":
        raise ReleaseLintError(f"{where}: {entry['version']}: {FEATURE_REFUSED}")


def _load_releases(releases_path: Path) -> list[dict]:
    """releases.json, validated; a `feature` entry is refused after the
    retirement line, and kept (as history) up to it."""
    catalog = _catalog()
    try:
        releases = catalog.load_releases(Path(releases_path))
    except catalog.ReleaseCatalogError as e:
        raise ReleaseLintError(str(e)) from e
    retired = release_version.parse(FEATURE_RETIRED_AFTER)[:3]
    for entry in releases:
        if release_version.parse(entry["version"])[:3] > retired:
            _refuse_feature(entry, str(releases_path))
    return releases


def floor_values(floor_module: Path) -> tuple[str, str]:
    """UPGRADE_FLOOR and BRIDGE_RELEASE, read from the module's text (it
    imports boxmunge, so it cannot be loaded here)."""
    text = Path(floor_module).read_text()
    values = []
    for name in ("UPGRADE_FLOOR", "BRIDGE_RELEASE"):
        found = re.findall(rf'^{name} = "([0-9.]+)"$', text, re.MULTILINE)
        if len(found) != 1:
            raise ReleaseLintError(f'{floor_module}: expected one line {name} = "X.Y.Z", '
                                   f"found {len(found)}")
        values.append(found[0])
    return values[0], values[1]


def load_pending(pending_path: Path) -> dict | None:
    """pending-release.json, validated; None when there is none."""
    path = Path(pending_path)
    if not path.exists():
        return None
    try:
        entry = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise ReleaseLintError(f"{path}: not valid JSON: {e}") from e
    where = f"{path}: must be {{\"version\": \"X.Y.Z\", \"class\": ..., \"breaking\": ...}}"
    if not isinstance(entry, dict) or set(entry) != {"version", "class", "breaking"}:
        raise ReleaseLintError(where)
    version = entry["version"]
    try:
        if release_version.is_candidate(version):
            raise ReleaseLintError(f"{where}: the release, not a candidate of it")
    except release_version.ReleaseVersionError as e:
        raise ReleaseLintError(f"{where}: {e}") from None
    if entry["class"] not in _catalog().RELEASE_CLASSES or not isinstance(entry["breaking"], bool):
        raise ReleaseLintError(f"{where}: class one of {', '.join(_catalog().RELEASE_CLASSES)}, "
                               f"breaking true or false")
    _refuse_feature(entry, str(path))
    return entry


def release_entry(version: str, releases_path: Path,
                  pending_path: Path) -> tuple[dict, list[dict]]:
    """The class and breaking flag of `version` (its releases.json entry, or
    for a candidate the pending one), and the releases its notes are
    compiled from."""
    final = release_version.final(version)
    releases = _load_releases(releases_path)
    listed = next((r for r in releases if r["version"] == final), None)
    pending = load_pending(pending_path)
    if not release_version.is_candidate(version):
        if listed is None:
            raise ReleaseLintError(
                f"{final} is not listed in {releases_path}; add it with its class "
                f"(breakfix for non-breaking, or security) and breaking flag before tagging")
        if pending is not None and pending["version"] == final:
            raise ReleaseLintError(
                f"{pending_path} still names {final}: it ships now, so remove that file "
                f"(its entry is in {releases_path})")
        return listed, releases
    if listed is not None:
        raise ReleaseLintError(
            f"{final} is already listed in {releases_path}, so it has shipped (or is listed "
            f"before it ships, which a version-check redeploy would offer to every box); a "
            f"candidate of it is refused. A candidate's release is named in {pending_path}")
    if pending is None or pending["version"] != final:
        raise ReleaseLintError(
            f"v{version} needs {pending_path} naming {final}: "
            f'{{"version": "{final}", "class": "breakfix|security", '
            f'"breaking": true|false}}')
    return pending, [*releases, pending]


def compiled_notes(version: str, notes_dir: Path, releases_path: Path,
                   floor_module: Path, pending_path: Path) -> bytes:
    """The upgrade-notes.json bytes for `version`, validated end to end."""
    floor, bridge = floor_values(floor_module)
    releases = {"releases": release_entry(version, releases_path, pending_path)[1]}
    try:
        return upgrade_notes.dump_notes(
            upgrade_notes.compile_notes(Path(notes_dir), version, releases, floor, bridge))
    except upgrade_notes.NotesError as e:
        raise ReleaseLintError(str(e)) from e


def classify_release(name: str, body: str) -> str:
    """The class a box infers from GitHub release text. Mirrors
    boxmunge.release_selection.github_release_class (tests cross-check)."""
    text = f"{name or ''}\n{body or ''}".lower()
    if MARKERS["security"] in text:
        return "security"
    if MARKERS["breakfix"] in text:
        return "breakfix"
    return "feature"


def is_breaking(name: str, body: str) -> bool:
    """Whether a box reads GitHub release text as breaking. Mirrors
    boxmunge.release_selection.github_release_breaking (tests cross-check)."""
    return BREAKING_MARKER in f"{name or ''}\n{body or ''}".lower()


def is_held(name: str) -> bool:
    """Whether a box reads a GitHub release as held: [held] in the title only.
    Mirrors boxmunge.release_selection.github_release_held (tests cross-check)."""
    return HELD_MARKER in (name or "").lower()


def neutralise_markers(text: str) -> str:
    """Quoted text with each class or hold marker turned into plain text:
    "[held] x" becomes "(held) x". Other brackets are left alone."""
    return _QUOTED_MARKER.sub(r"(\1)", text)


def compose_notes(preamble: str, changelog: str) -> str:
    """The release notes: the generated preamble, verbatim, then the
    changelog with its markers neutralised."""
    quoted = neutralise_markers(changelog)
    if (classify_release("", quoted) != "feature" or is_breaking("", quoted)
            or HELD_MARKER in quoted.lower()):
        raise ReleaseLintError(
            f"the changelog still reads as a marker after neutralising: {quoted!r}")
    return f"{preamble.rstrip()}\n\n{quoted}"


def plan_release(tag: str, releases_path: Path, pyproject_path: Path,
                 pending_path: Path) -> ReleasePlan:
    version = _tag_version(tag)
    declared = pyproject_release(pyproject_path)
    if declared != version:
        raise ReleaseLintError(
            f"tag {tag} does not match pyproject.toml version {declared} (for {tag}, "
            f"set it to \"{release_version.to_pep440(version)}\")")
    final = release_version.final(version)
    candidate = release_version.is_candidate(version)
    entry, _releases = release_entry(version, releases_path, pending_path)
    cls, breaking = entry["class"], entry["breaking"]
    _refuse_feature(entry, f"v{version}")
    major, _minor, patch, _rc = release_version.parse(final)
    if breaking and patch != 0:
        raise ReleaseLintError(
            f"{final} is marked breaking, but breaking changes bump the minor version; "
            f"release them as X.Y.0, or set \"breaking\": false if nothing breaks")
    markers = [m for m in (MARKERS.get(cls), BREAKING_MARKER if breaking else None) if m]
    title = " ".join([f"v{version}", *markers])
    if candidate:
        notes = [CANDIDATE_PREAMBLE.format(version=version, final=final,
                                           owner_class=owner_class(cls, breaking))]
    elif breaking:
        notes = [SECURITY_BREAKING_PREAMBLE] if cls == "security" else []
    else:
        notes = [PREAMBLE[cls].format(major=major)]
    if breaking:
        notes.append(BREAKING_PREAMBLE)
    return ReleasePlan(version, cls, breaking, candidate, title, "\n\n".join(notes) + "\n")


def verify_prerelease(view: dict, expected: bool) -> None:
    """The GitHub pre-release flag of `gh release view --json isPrerelease`
    must be `expected`; an answer without it is refused."""
    flag = view.get("isPrerelease")
    if not isinstance(flag, bool):
        raise ReleaseLintError(
            f"the release view has no boolean isPrerelease ({flag!r}); pass "
            f"--json name,body,isPrerelease to gh release view")
    if flag != expected:
        want = ("a GitHub pre-release: a release candidate must never read as a release"
                if expected else "not a GitHub pre-release: boxes on the GitHub fallback "
                "would never see it")
        raise ReleaseLintError(f"the release's isPrerelease is {str(flag).lower()}; it must "
                               f"be {want}")


def verify_release(name: str, body: str, expected: str, expected_breaking: bool) -> None:
    if HELD_MARKER in f"{name or ''}\n{body or ''}".lower():
        raise ReleaseLintError(
            f"release text carries {HELD_MARKER}, but a release is published unheld: "
            f"remove it from the draft's title/notes. To hold a published release, trip "
            f"the circuit breaker and add {HELD_MARKER} to its title (docs/DEVELOPMENT.md).")
    found = classify_release(name, body)
    if found != expected:
        raise ReleaseLintError(
            f"release text classifies as {found}, but releases.json says {expected}; "
            f"boxes using the GitHub fallback would treat it as {found}. "
            f"Edit the draft's title/notes so only the {expected} marker appears.")
    if expected in MARKERS and MARKERS[expected] not in (name or "").lower():
        raise ReleaseLintError(f"release title {name!r} lacks {MARKERS[expected]}")
    found_breaking = is_breaking(name, body)
    if found_breaking != expected_breaking:
        state = "breaking" if found_breaking else "not breaking"
        fix = (f"put {BREAKING_MARKER} in the title" if expected_breaking
               else f"remove every {BREAKING_MARKER}")
        raise ReleaseLintError(
            f"release text reads as {state}, but releases.json says breaking: "
            f"{str(expected_breaking).lower()}; boxes using the GitHub fallback would "
            f"treat it as {state}. Edit the draft's title/notes to {fix}.")
    if expected_breaking and BREAKING_MARKER not in (name or "").lower():
        raise ReleaseLintError(f"release title {name!r} lacks {BREAKING_MARKER}")


def audit_releases(releases_path: Path, github: list[dict],
                   held: set[str] = frozenset()) -> list[str]:
    """Raise listing every releases.json entry whose published GitHub release
    is missing or reads differently from its entry, or is held (or not)
    against `held`. Returns the tags held on GitHub."""
    releases = _load_releases(releases_path)
    published = {r.get("tag_name"): r for r in github
                 if not r.get("draft") and not r.get("prerelease")}
    problems = [f"--held {v}: not a release listed in {releases_path}"
                for v in sorted(held - {entry["version"] for entry in releases})]
    held_tags = []
    for entry in releases:
        tag = f"v{entry['version']}"
        release = published.get(tag)
        if release is None:
            problems.append(f"{tag}: no published GitHub release")
            continue
        name, body = release.get("name") or "", release.get("body") or ""
        problems += _hold_problems(tag, name, body, entry["version"] in held)
        if is_held(name):
            held_tags.append(tag)
        found = classify_release(name, body)
        if found != entry["class"]:
            problems.append(f"{tag}: GitHub text reads as {found}, releases.json says "
                            f"{entry['class']}")
        if is_breaking(name, body) != entry["breaking"]:
            want = "add" if entry["breaking"] else "remove"
            problems.append(f"{tag}: GitHub text {'lacks' if entry['breaking'] else 'has'} "
                            f"{BREAKING_MARKER}, releases.json says breaking: "
                            f"{str(entry['breaking']).lower()} ({want} it)")
    if problems:
        raise ReleaseLintError(
            f"{len(problems)} release(s) on GitHub disagree with releases.json:\n  "
            + "\n  ".join(problems))
    return held_tags


def _hold_problems(tag: str, name: str, body: str, should_hold: bool) -> list[str]:
    problems = []
    if HELD_MARKER in body.lower() and not is_held(name):
        problems.append(f"{tag}: {HELD_MARKER} in its notes does nothing (boxes read it from "
                        f"the title only); move it to the title, or remove it")
    if should_hold and not is_held(name):
        problems.append(f"{tag}: held, but its GitHub title lacks {HELD_MARKER} (add it)")
    elif is_held(name) and not should_hold:
        problems.append(f"{tag}: its GitHub title carries {HELD_MARKER}, but --held does not "
                        f"name it (remove it, or pass --held {tag[1:]})")
    return problems


def _cmd_check(args: argparse.Namespace) -> None:
    plan = plan_release(args.tag, Path(args.releases), Path(args.pyproject), Path(args.pending))
    notes = json.loads(compiled_notes(plan.version, Path(args.notes_dir), Path(args.releases),
                                      Path(args.floor_module), Path(args.pending)))
    Path(args.notes_out).write_text(plan.notes)
    with open(args.github_output, "a") as out:
        out.write(f"class={plan.release_class}\n"
                  f"breaking={str(plan.breaking).lower()}\n"
                  f"prerelease={str(plan.prerelease).lower()}\ntitle={plan.title}\n")
    print(f"{args.tag}: class {plan.release_class}, breaking {plan.breaking}, "
          f"prerelease {plan.prerelease}, title {plan.title!r}; "
          f"upgrade notes: {len(notes['entries'])} entries")


def _cmd_notes(args: argparse.Namespace) -> None:
    generated = json.loads(Path(args.generated_json).read_text())
    if not isinstance(generated, dict) or not isinstance(generated.get("body"), str):
        raise ReleaseLintError(
            f"{args.generated_json}: no release notes body in the generate-notes answer: "
            f"{json.dumps(generated)[:300]}")
    Path(args.out).write_text(compose_notes(Path(args.preamble).read_text(),
                                            generated["body"]))
    print(f"release notes written to {args.out}")


def _cmd_verify(args: argparse.Namespace) -> None:
    view = json.loads(Path(args.release_json).read_text())
    if not isinstance(view, dict):
        raise ReleaseLintError(f"{args.release_json}: expected a release object")
    breaking, prerelease = args.breaking == "true", args.prerelease == "true"
    verify_release(view.get("name") or "", view.get("body") or "", args.release_class,
                   breaking)
    verify_prerelease(view, prerelease)
    print(f"release text classifies as {args.release_class}, breaking {breaking}, "
          f"prerelease {prerelease}")


def _cmd_audit(args: argparse.Namespace) -> None:
    github = json.loads(Path(args.github_releases).read_text())
    if not isinstance(github, list):
        raise ReleaseLintError(f"{args.github_releases}: expected a JSON list of releases")
    if github and all(isinstance(page, list) for page in github):
        github = [r for page in github for r in page]  # gh api --slurp pages
    if not all(isinstance(r, dict) for r in github):
        raise ReleaseLintError(f"{args.github_releases}: expected release objects")
    held = audit_releases(Path(args.releases), github, set(args.held))
    print(f"every release in {args.releases} reads the same on GitHub; "
          f"held on GitHub: {', '.join(held) or 'none'}")


def _cmd_upgrade_notes(args: argparse.Namespace) -> None:
    version = _tag_version(args.tag)
    data = compiled_notes(version, Path(args.notes_dir), Path(args.releases),
                          Path(args.floor_module), Path(args.pending))
    Path(args.out).write_bytes(data)
    print(f"{args.out}: upgrade notes for {version}, "
          f"{len(json.loads(data)['entries'])} entries, {len(data)} bytes")


def _cmd_version(args: argparse.Namespace) -> None:
    print(pyproject_release(Path(args.pyproject)))


def _add_notes_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--pending", default=str(PENDING_JSON))
    parser.add_argument("--notes-dir", default=str(NOTES_DIR))
    parser.add_argument("--floor-module", default=str(FLOOR_MODULE))


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check")
    check.add_argument("--tag", required=True)
    check.add_argument("--releases", default=str(RELEASES_JSON))
    check.add_argument("--pyproject", default=str(PYPROJECT))
    check.add_argument("--github-output", required=True)
    check.add_argument("--notes-out", required=True)
    _add_notes_args(check)
    notes = sub.add_parser("notes")
    notes.add_argument("--preamble", required=True)
    notes.add_argument("--generated-json", required=True)
    notes.add_argument("--out", required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--release-json", required=True)
    verify.add_argument("--class", dest="release_class", required=True,
                        choices=("breakfix", "security"))
    verify.add_argument("--breaking", required=True, choices=("true", "false"))
    verify.add_argument("--prerelease", required=True, choices=("true", "false"))
    audit = sub.add_parser("audit")
    audit.add_argument("--github-releases", required=True)
    audit.add_argument("--releases", default=str(RELEASES_JSON))
    audit.add_argument("--held", action="append", default=[], metavar="X.Y.Z",
                       help="a version the circuit breaker holds (repeat for each)")
    compiled = sub.add_parser("upgrade-notes")
    compiled.add_argument("--tag", required=True)
    compiled.add_argument("--out", required=True)
    compiled.add_argument("--releases", default=str(RELEASES_JSON))
    _add_notes_args(compiled)
    version = sub.add_parser("version")
    version.add_argument("--pyproject", default=str(PYPROJECT))
    args = parser.parse_args(argv)
    try:
        {"check": _cmd_check, "notes": _cmd_notes, "verify": _cmd_verify,
         "audit": _cmd_audit, "upgrade-notes": _cmd_upgrade_notes,
         "version": _cmd_version}[args.command](args)
    except ReleaseLintError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
