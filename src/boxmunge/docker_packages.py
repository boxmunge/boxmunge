# SPDX-License-Identifier: Apache-2.0
"""The Docker packages on the host, and the versions a patch run moves them to.

bootstrap/init-host.sh installs Docker Engine, its CLI, containerd.io (which
carries runc) and the buildx and Compose plugins from Docker's own apt
repository. The OS's unattended-upgrades never matches that repository;
boxmunge patches these packages itself, in the maintenance window
(docker_patch), so the daemon restart they bring is sequenced with the
projects.

A patch stays within the installed Engine's major version: the Engine
packages move to the newest version of that series the repository offers,
everything else to apt's candidate. A newer Engine major is reported (status,
`health`, `doctor`) and left to the operator, as a feature upgrade.

Everything here reads `apt-cache policy`, which needs no root and changes
nothing. The package lists it reads are as fresh as the last `apt-get update`.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass

# Installed with docker-ce (docker-ce-rootless-extras is its Recommends).
PACKAGES = ("docker-ce", "docker-ce-cli", "docker-ce-rootless-extras", "containerd.io",
            "docker-buildx-plugin", "docker-compose-plugin")
# Versioned together: the Engine series.
ENGINE_SERIES = ("docker-ce", "docker-ce-cli", "docker-ce-rootless-extras")
MAJOR_UPGRADE_COMMAND = ("apt-get install --only-upgrade docker-ce docker-ce-cli "
                         "docker-ce-rootless-extras")
_DPKG_STATUS = "/var/lib/dpkg/status"
_VERSION_LINE = re.compile(r"^ (\*\*\*| {3}) (\S+) (-?\d+)$")
_SOURCE_LINE = re.compile(r"^ {8}-?\d+ (\S+)")


class PackageQueryError(Exception):
    """apt-cache could not be run or its output could not be read."""


@dataclass(frozen=True)
class Package:
    """One package as apt sees it. `versions`: the version table, newest
    first, each with whether a repository still offers it (one only in the
    dpkg status file cannot be downloaded again)."""
    name: str
    installed: str | None
    candidate: str | None
    versions: tuple[tuple[str, bool], ...]

    def downloadable(self, version: str) -> bool:
        return any(v == version and offered for v, offered in self.versions)


def major(version: str) -> int:
    """The upstream major version of a Debian package version
    (`5:29.1.3-1~debian.13~trixie` -> 29)."""
    upstream = version.split(":", 1)[-1]
    match = re.match(r"(\d+)\.", upstream)
    if match is None:
        raise PackageQueryError(f"cannot read a major version from {version!r}")
    return int(match.group(1))


def parse_policy(text: str) -> dict[str, Package]:
    """Every package in `apt-cache policy <pkg>...` output."""
    found: dict[str, Package] = {}
    name: str | None = None
    fields: dict[str, str] = {}
    versions: list[tuple[str, list[str]]] = []

    def close() -> None:
        if name is not None:
            installed = fields.get("Installed", "(none)")
            candidate = fields.get("Candidate", "(none)")
            found[name] = Package(
                name, None if installed == "(none)" else installed,
                None if candidate == "(none)" else candidate,
                tuple((v, any(s != _DPKG_STATUS for s in sources)) for v, sources in versions))

    for line in text.splitlines():
        if line and not line.startswith(" ") and line.endswith(":"):
            close()
            name, fields, versions = line[:-1], {}, []
        elif (match := _VERSION_LINE.match(line)) is not None:
            versions.append((match.group(2), []))
        elif (match := _SOURCE_LINE.match(line)) is not None and versions:
            versions[-1][1].append(match.group(1))
        elif ":" in line and line.startswith("  ") and not line.startswith("   "):
            key, value = line.strip().split(":", 1)
            fields[key] = value.strip()
    close()
    return found


def query(names: tuple[str, ...] = PACKAGES) -> dict[str, Package]:
    """The Docker packages apt knows of, installed or not."""
    try:
        result = subprocess.run(["apt-cache", "policy", *names], capture_output=True,
                                text=True, check=False, timeout=60,
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired) as e:
        raise PackageQueryError(f"cannot run apt-cache policy: {e}") from e
    if result.returncode != 0:
        raise PackageQueryError(f"apt-cache policy failed (exit {result.returncode}): "
                                f"{result.stderr.strip()}")
    return parse_policy(result.stdout)


@dataclass(frozen=True)
class Plan:
    """What a patch run would install: package -> (installed, target), and
    the newer Engine major the repository offers that it leaves alone."""
    changes: dict[str, tuple[str, str]]
    new_major: str | None


def plan(packages: dict[str, Package]) -> Plan:
    """The versions to move each installed Docker package to."""
    engine = packages.get("docker-ce")
    series = major(engine.installed) if engine is not None and engine.installed else None
    changes: dict[str, tuple[str, str]] = {}
    new_major = None
    for name, pkg in sorted(packages.items()):
        if pkg.installed is None or pkg.candidate is None:
            continue
        target = pkg.candidate
        if name in ENGINE_SERIES and series is not None and major(target) != series:
            if name == "docker-ce" and major(target) > series:
                new_major = target
            # Newest first: the first hit is a newer release of the series,
            # or the installed version itself (nothing newer is offered).
            target = next((v for v, offered in pkg.versions if v == pkg.installed
                           or (offered and major(v) == series)), pkg.installed)
        if target != pkg.installed:
            changes[name] = (pkg.installed, target)
    return Plan(changes, new_major)
