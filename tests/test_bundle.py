"""Regression tests for the release bundle (Makefile `bundle` target).

The v0.4.0 → v0.4.1 hotfix was caused by `caddy/` being added to the source
tree but missed in the Makefile's `cp -r` line. These tests pin down which
top-level directories MUST be present in the tarball so the same class of bug
fails CI noisily.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import tomllib
from pathlib import Path

import pytest

from boxmunge.release_version import from_pep440

REPO_ROOT = Path(__file__).resolve().parent.parent

REQUIRED_BUNDLE_DIRS = [
    "bootstrap",
    "src",
    "systemd",
    "config",
    "on-server",
    "scripts",
    "caddy",
    # canary/ ships in the release bundle so install.sh + the upgrade shim
    # can place it at /opt/boxmunge/canary, where `boxmunge self-test` looks
    # for it. Without this, self-test errors with "Canary project not found"
    # on every real install (regression caught during v0.5.4 fleet test).
    "canary",
    # system/ ships so install.sh can build + run the boxmunge-system
    # container (age/rclone isolation). Excluding it meant the container could
    # never be provisioned on a real install — only the host fallback ran.
    "system",
]

REQUIRED_BUNDLE_FILES = [
    "install.sh",
    "pyproject.toml",
    # The hash-pinned dependencies install.sh and the upgrade shim install;
    # MCP among them, so it survives every upgrade.
    "requirements-build.txt",
    "requirements-tui.txt",
    "requirements-mcp.txt",
]


def _read_version(pyproject: Path = REPO_ROOT / "pyproject.toml") -> str:
    """The release as the bundle is named by it: semver (0.12.0-rc.1), not
    pyproject's PEP 440 (0.12.0rc1)."""
    with pyproject.open("rb") as f:
        return from_pep440(tomllib.load(f)["project"]["version"])


def _make_has_eval() -> bool:
    """GNU make 4 or later: macOS ships GNU make 3.81, which has no --eval."""
    if shutil.which("make") is None:
        return False
    probe = subprocess.run(["make", "--eval", "x: ; @:", "-f", os.devnull, "x"],
                           capture_output=True, text=True)
    return probe.returncode == 0


@pytest.mark.parametrize("pep440,semver", [("0.12.0", "0.12.0"), ("0.12.0rc1", "0.12.0-rc.1")])
def test_the_bundle_is_named_in_semver(tmp_path: Path, pep440: str, semver: str) -> None:
    """A release candidate's pyproject says 0.12.0rc1; the Makefile, the
    installer build and this test all name its bundle boxmunge-0.12.0-rc.1."""
    if not _make_has_eval():
        pytest.skip("needs GNU make 4 or later (make --eval); this make has none or is older")
    (tmp_path / "src" / "boxmunge").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "src" / "boxmunge" / "release_version.py",
                tmp_path / "src" / "boxmunge")
    shutil.copy(REPO_ROOT / "Makefile", tmp_path)
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname = "boxmunge-server"\nversion = "{pep440}"\n')
    made = subprocess.run(["make", "--no-print-directory", "--eval",
                           "print-bundle: ; @echo $(BUNDLE)", "print-bundle", "DIST=d"],
                          cwd=tmp_path, capture_output=True, text=True, check=True)
    assert made.stdout.strip() == f"d/boxmunge-{semver}.tar.gz"
    assert _read_version(tmp_path / "pyproject.toml") == semver
    installer = (REPO_ROOT / "scripts" / "build-installer.sh").read_text()
    assert 'BUNDLE="dist/boxmunge-${VERSION}.tar.gz"' in installer
    assert "release_version.py pyproject pyproject.toml" in installer


def test_the_box_extracts_the_bundle_with_fresh_mtimes() -> None:
    """Every bundle entry has mtime 0 (build-bundle.py). BuildKit's context
    sync skips a file whose size and mtime it already holds, so a box that
    kept those mtimes would build a same-size edit's older content into its
    images. Both on-box extractions take the extraction time instead (-m)."""
    installer = (REPO_ROOT / "scripts" / "build-installer.sh").read_text()
    assert "base64 -d | tar xzm -C" in installer
    shim = (REPO_ROOT / "scripts" / "boxmunge-upgrade.d" / "release.sh").read_text()
    extracts = re.findall(r"\btar x\w*", shim)
    assert extracts == ["tar xzmf"], extracts


def test_the_makefile_refuses_a_version_that_is_no_release(tmp_path: Path) -> None:
    if shutil.which("make") is None:
        pytest.skip("make not available")
    (tmp_path / "src" / "boxmunge").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "src" / "boxmunge" / "release_version.py",
                tmp_path / "src" / "boxmunge")
    shutil.copy(REPO_ROOT / "Makefile", tmp_path)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "b"\nversion = "0.12.0.dev1"\n')
    made = subprocess.run(["make", "-n", "bundle"], cwd=tmp_path, capture_output=True, text=True)
    assert made.returncode != 0 and "not a release" in made.stderr


@pytest.fixture(scope="module")
def bundle_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("make") is None:
        pytest.skip("make not available")
    # Built outside the checkout, so parallel test workers (and a developer's
    # own `make bundle`) never share dist/.stage.
    dist = tmp_path_factory.mktemp("dist")
    subprocess.run(
        ["make", "bundle", f"DIST={dist}"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    )
    version = _read_version()
    path = dist / f"boxmunge-{version}.tar.gz"
    assert path.is_file(), f"bundle not built at {path}"
    return path


def _tarball_members(path: Path) -> set[str]:
    with tarfile.open(path, "r:gz") as tf:
        return set(tf.getnames())


def test_bundle_contains_required_top_level_dirs(bundle_path: Path):
    members = _tarball_members(bundle_path)
    for d in REQUIRED_BUNDLE_DIRS:
        prefix = f"boxmunge/{d}/"
        matched = [m for m in members if m.startswith(prefix)]
        assert matched, f"bundle missing required directory: {d}"


def test_bundle_contains_required_files(bundle_path: Path):
    members = _tarball_members(bundle_path)
    for f in REQUIRED_BUNDLE_FILES:
        assert f"boxmunge/{f}" in members, f"bundle missing required file: {f}"


def test_bundle_excludes_pycache(bundle_path: Path):
    members = _tarball_members(bundle_path)
    bad = [m for m in members if "__pycache__" in m or m.endswith(".pyc")]
    assert not bad, f"bundle contains pycache artifacts: {bad[:5]}"


def test_bundle_excludes_dev_only_dirs(bundle_path: Path):
    members = _tarball_members(bundle_path)
    forbidden_prefixes = [
        "boxmunge/tests/",
        "boxmunge/cli/",
        "boxmunge/sample-project/",
        "boxmunge/services/",
        "boxmunge/build/",
        "boxmunge/dist/",
        "boxmunge/.git/",
        "boxmunge/.venv/",
        "boxmunge/docs/superpowers/",
    ]
    for prefix in forbidden_prefixes:
        leaked = [m for m in members if m.startswith(prefix)]
        assert not leaked, f"bundle leaked dev-only path {prefix}: {leaked[:3]}"


def test_caddy_maintenance_page_bundled(bundle_path: Path):
    """v0.4.0 hotfix regression: maintenance page must be in the bundle."""
    members = _tarball_members(bundle_path)
    assert "boxmunge/caddy/maintenance/index.html" in members, (
        "bundle missing caddy/maintenance/index.html (v0.4.1 hotfix regression)"
    )




def test_caddy_release_floor_bundled(bundle_path: Path):
    """install.sh seeds Caddy's approved digest from it; without it every
    install fails before Caddy starts."""
    assert "boxmunge/caddy/floor/compose.yml" in _tarball_members(bundle_path)
