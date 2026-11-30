# SPDX-License-Identifier: Apache-2.0
"""Release version names: the one place that maps PEP 440 to semver.

A release is X.Y.Z, or a release candidate of one, X.Y.Z-rc.N. Tags, the
release bundle, config/version on a box, the upgrade shim and upgrade notes
all name a release in semver. pyproject.toml names it in PEP 440, which
normalises 0.12.0-rc.1 to 0.12.0rc1; package metadata reports that form.
from_pep440 and to_pep440 convert between the two, and nothing else in the
repository does.

Semver precedence: X.Y.Z-rc.N comes before X.Y.Z, and rc.1 before rc.2.

Stdlib only, with no boxmunge imports: scripts/release-lint.py imports this
before any dependency is installed, and the Makefile, build-installer.sh and
install.sh run it as a script:

    python3 -P src/boxmunge/release_version.py pyproject pyproject.toml
    python3 -P src/boxmunge/release_version.py semver 0.12.0rc1
"""
from __future__ import annotations

import re
import sys

_PART = r"(0|[1-9][0-9]{0,4})"
_RC = r"[1-9][0-9]{0,3}"
_CORE = rf"{_PART}\.{_PART}\.{_PART}"
RELEASE_RE = re.compile(rf"{_CORE}(?:-rc\.({_RC}))?")
PEP440_RE = re.compile(rf"{_CORE}(?:rc({_RC}))?")
# Any semver version, as the upgrade shim reads one (SEMVER_RE in
# scripts/boxmunge-upgrade.d/state.sh): what a box may record it runs.
SEMVER_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")


class ReleaseVersionError(ValueError):
    """Not a release version in the form asked for."""


def _show(value: object) -> str:
    text = repr(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _match(pattern: re.Pattern[str], value: object, form: str) -> re.Match[str]:
    match = pattern.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ReleaseVersionError(f"{_show(value)} is not a release {form}")
    return match


def parse(version: object) -> tuple[int, int, int, int | None]:
    """(major, minor, patch, rc) of a semver release X.Y.Z or X.Y.Z-rc.N;
    rc is None for X.Y.Z. Anything else (a v prefix, another pre-release,
    a build, leading zeros) is refused."""
    match = _match(RELEASE_RE, version, "X.Y.Z or X.Y.Z-rc.N")
    major, minor, patch, rc = match.groups()
    return int(major), int(minor), int(patch), int(rc) if rc else None


def is_candidate(version: object) -> bool:
    """True for X.Y.Z-rc.N, False for X.Y.Z; refuses anything else."""
    return parse(version)[3] is not None


def final(version: object) -> str:
    """The X.Y.Z a release names: itself, or the release a candidate is for."""
    major, minor, patch, _rc = parse(version)
    return f"{major}.{minor}.{patch}"


def precedence(version: object) -> tuple[int, int, int, int, int]:
    """A release as a key whose order is semver precedence."""
    major, minor, patch, rc = parse(version)
    return (major, minor, patch, 0, rc) if rc is not None else (major, minor, patch, 1, 0)


def from_pep440(version: object) -> str:
    """The semver of a canonical PEP 440 release: 0.12.0rc1 is 0.12.0-rc.1."""
    match = _match(PEP440_RE, version, "in canonical PEP 440 (X.Y.Z or X.Y.ZrcN)")
    major, minor, patch, rc = match.groups()
    return f"{major}.{minor}.{patch}" + (f"-rc.{rc}" if rc else "")


def to_pep440(version: object) -> str:
    """The canonical PEP 440 of a semver release: 0.12.0-rc.1 is 0.12.0rc1."""
    major, minor, patch, rc = parse(version)
    return f"{major}.{minor}.{patch}" + (f"rc{rc}" if rc is not None else "")


def semver_precedence(version: object) -> tuple:
    """Any semver version (SEMVER_RE) as a key whose order is semver
    precedence, as the upgrade shim's semver_lt compares: a box may record a
    pre-release this pipeline never makes (X.Y.Z-beta), and it still comes
    before X.Y.Z."""
    _match(SEMVER_RE, version, "in semver")
    core, _, pre = version.partition("-")  # type: ignore[union-attr]
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return nums, 1, ()
    return nums, 0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                          for p in pre.split("."))


def _main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in ("pyproject", "semver"):
        print("usage: release_version.py pyproject <pyproject.toml> | semver <PEP 440 version>",
              file=sys.stderr)
        return 2
    mode, value = argv
    try:
        if mode == "pyproject":
            import tomllib
            with open(value, "rb") as f:
                value = tomllib.load(f)["project"]["version"]
        print(from_pep440(value))
    except (OSError, KeyError, ValueError) as e:  # TOMLDecodeError is a ValueError
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
