# SPDX-License-Identifier: Apache-2.0
"""boxmunge.release_version: the one mapping between PEP 440 (pyproject.toml,
package metadata) and semver (tags, bundles, config/version, the shim)."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from boxmunge import release_version as rv

REPO = Path(__file__).resolve().parents[1]
MODULE = REPO / "src" / "boxmunge" / "release_version.py"

PAIRS = [("0.12.0", "0.12.0"), ("0.12.0-rc.1", "0.12.0rc1"), ("1.0.0-rc.12", "1.0.0rc12"),
         ("0.0.0", "0.0.0"), ("99999.99999.99999-rc.9999", "99999.99999.99999rc9999")]
NOT_RELEASES = ["0.12", "v0.12.0", "0.12.0-rc1", "0.12.0-rc.0", "0.12.0-rc.01",
                "0.12.0-RC.1", "0.12.0-beta.1", "0.12.0-rc.1.1", "0.12.0-rc.1+abc",
                "0.12.0+abc", "00.12.0", "0.012.0", "0.12.0 ", " 0.12.0", "0.12.0\n",
                "0.12.0-rc.", "0.12.0-", "123456.0.0", "0.12.0-rc.12345", "", None, 12]
NOT_PEP440 = ["0.12.0-rc.1", "0.12.0.rc1", "0.12.0rc", "0.12.0rc0", "0.12.0c1", "0.12.0a1",
              "0.12.0b1", "0.12.0.dev1", "0.12.0.post1", "0.12.0rc1+local", "v0.12.0",
              "0.12.0RC1", "0.12", "0.12.0\n", "", None]


@pytest.mark.parametrize("semver,pep440", PAIRS)
def test_round_trips(semver: str, pep440: str) -> None:
    assert rv.to_pep440(semver) == pep440
    assert rv.from_pep440(pep440) == semver
    assert rv.from_pep440(rv.to_pep440(semver)) == semver
    assert rv.to_pep440(rv.from_pep440(pep440)) == pep440


def test_the_mapping_agrees_with_packaging() -> None:
    """Our canonical PEP 440 is what pip and package metadata report."""
    packaging_version = pytest.importorskip("packaging.version")
    for semver, pep440 in PAIRS:
        assert str(packaging_version.Version(semver)) == pep440


@pytest.mark.parametrize("value", NOT_RELEASES)
def test_refuses_what_is_not_a_semver_release(value: object) -> None:
    for fn in (rv.parse, rv.to_pep440, rv.final, rv.is_candidate, rv.precedence):
        with pytest.raises(rv.ReleaseVersionError):
            fn(value)


@pytest.mark.parametrize("value", NOT_PEP440)
def test_refuses_what_is_not_a_canonical_pep440_release(value: object) -> None:
    with pytest.raises(rv.ReleaseVersionError):
        rv.from_pep440(value)


def test_parts() -> None:
    assert rv.parse("0.12.0-rc.3") == (0, 12, 0, 3)
    assert rv.parse("0.12.0") == (0, 12, 0, None)
    assert rv.final("0.12.0-rc.3") == "0.12.0" and rv.final("0.12.0") == "0.12.0"
    assert rv.is_candidate("0.12.0-rc.3") and not rv.is_candidate("0.12.0")


ORDERED = ["0.11.11", "0.12.0-rc.1", "0.12.0-rc.2", "0.12.0-rc.10", "0.12.0", "0.12.1-rc.1",
           "0.12.1", "1.0.0-rc.1", "1.0.0"]


def test_precedence_is_semver() -> None:
    assert sorted(reversed(ORDERED), key=rv.precedence) == ORDERED
    assert sorted(reversed(ORDERED), key=rv.semver_precedence) == ORDERED


def test_semver_precedence_orders_other_pre_releases_too() -> None:
    """A box may record a pre-release this pipeline never makes."""
    assert rv.semver_precedence("1.0.0-beta") < rv.semver_precedence("1.0.0-rc.1")
    assert rv.semver_precedence("1.0.0-rc.1") < rv.semver_precedence("1.0.0")
    with pytest.raises(rv.ReleaseVersionError):
        rv.semver_precedence("1.0")


def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-P", str(MODULE), *args],
                          capture_output=True, text=True, check=False)


def test_cli_maps_pyproject_and_a_version(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "x"\nversion = "0.12.0rc2"\n')
    assert _cli("pyproject", str(pyproject)).stdout == "0.12.0-rc.2\n"
    assert _cli("semver", "0.12.0").stdout == "0.12.0\n"


@pytest.mark.parametrize("args", [("semver", "0.12.0-rc.1"), ("semver", "0.12.0.dev1"),
                                  ("pyproject", "/nonexistent/pyproject.toml"),
                                  ("semver",), ("other", "0.12.0")])
def test_cli_fails_loudly(args: tuple[str, ...]) -> None:
    proc = _cli(*args)
    assert proc.returncode != 0 and proc.stdout == "" and proc.stderr


def test_repository_pyproject_version_maps() -> None:
    proc = _cli("pyproject", str(REPO / "pyproject.toml"))
    assert proc.returncode == 0, proc.stderr
    rv.parse(proc.stdout.strip())


def test_build_version_is_semver(monkeypatch: pytest.MonkeyPatch) -> None:
    """config/version is written from it, and the shim refuses PEP 440 there."""
    import importlib.metadata

    from boxmunge import version
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "0.12.0rc1")
    assert version.get_build_version().partition("+")[0] == "0.12.0-rc.1"
    monkeypatch.setattr(importlib.metadata, "version", lambda name: "0.12.0.dev1")
    with pytest.raises(rv.ReleaseVersionError):
        version.get_build_version()
