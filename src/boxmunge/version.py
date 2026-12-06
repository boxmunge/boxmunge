# SPDX-License-Identifier: Apache-2.0
"""Git-aware version tracking for boxmunge.

Version string format: <semver>+<commit-hash>
Example: 0.2.0+abc1234, or 0.12.0-rc.1+abc1234 for a release candidate

Semver, never PEP 440: the package metadata says 0.12.0rc1, and the upgrade
shim refuses that in config/version (boxmunge.release_version maps it).

Semver drives migration decisions. Commit hash provides traceability.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from boxmunge.paths import BoxPaths

FALLBACK_VERSION = "0.0.0"


def parse_version_string(version: str) -> tuple[str, str | None]:
    """Parse 'semver+commit' into (semver, commit). Returns (FALLBACK, None) for empty."""
    if not version.strip():
        return FALLBACK_VERSION, None
    if "+" in version:
        semver, commit = version.split("+", 1)
        return semver, commit
    return version.strip(), None


def format_version_string(semver: str, commit: str | None = None) -> str:
    """Format semver and optional commit into a version string."""
    if commit:
        return f"{semver}+{commit}"
    return semver


def read_installed_version(paths: BoxPaths) -> str:
    """Read the installed version from the version file."""
    if not paths.version_file.exists():
        return FALLBACK_VERSION
    return paths.version_file.read_text().strip()


def write_installed_version(
    paths: BoxPaths, semver: str, commit: str | None = None
) -> None:
    """Write the version string to the version file: root:deploy 0640, as the
    upgrade shim expects (it reads the record as root, confined with no
    capabilities, so a record owned by deploy at 0600 is unreadable to it and
    blocks the readiness check of the next release), and deploy reads it
    through the group. Off a box (not root, or no deploy user) the file stays
    the writer's."""
    from boxmunge.fileutil import atomic_write_bytes
    from boxmunge.fs_walk import deploy_ids, running_as_root
    ids = deploy_ids() if running_as_root() else None
    atomic_write_bytes(
        paths.version_file,
        (format_version_string(semver, commit) + "\n").encode("utf-8"),
        mode=0o640,
        owner=(0, ids[1]) if ids else None,
    )


def get_release_semver() -> str:
    """The running release's semver, from package metadata alone (no git).
    Raises ReleaseVersionError when the metadata is not a release's version."""
    from importlib.metadata import version, PackageNotFoundError

    from boxmunge.release_version import from_pep440

    try:
        return from_pep440(version("boxmunge-server"))
    except PackageNotFoundError:
        return FALLBACK_VERSION


def get_build_version() -> str:
    """Get version from package metadata (as semver) + git commit if available.
    Raises ReleaseVersionError when the metadata is not a release's version."""
    import subprocess

    semver = get_release_semver()
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=True, timeout=5,
        )
        commit = result.stdout.strip()
    except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired):
        commit = None

    return format_version_string(semver, commit)
