"""The Docker packages' versions, as apt-cache policy reports them, and the
versions a patch run moves them to: within the installed Engine major."""
from __future__ import annotations

import pytest

from boxmunge.docker_packages import PackageQueryError, major, parse_policy, plan

POLICY = """\
docker-ce:
  Installed: 5:29.1.2-1~debian.13~trixie
  Candidate: 5:30.0.1-1~debian.13~trixie
  Version table:
     5:30.0.1-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     5:29.1.4-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     5:29.1.3-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
 *** 5:29.1.2-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
        100 /var/lib/dpkg/status
docker-ce-cli:
  Installed: 5:29.1.2-1~debian.13~trixie
  Candidate: 5:30.0.1-1~debian.13~trixie
  Version table:
     5:30.0.1-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
     5:29.1.4-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
 *** 5:29.1.2-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
        100 /var/lib/dpkg/status
containerd.io:
  Installed: 1.7.27-1
  Candidate: 2.2.1-1~debian.13~trixie
  Version table:
     2.2.1-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
 *** 1.7.27-1 100
        100 /var/lib/dpkg/status
docker-compose-plugin:
  Installed: 2.40.3-1~debian.13~trixie
  Candidate: 2.40.3-1~debian.13~trixie
  Version table:
 *** 2.40.3-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
        100 /var/lib/dpkg/status
docker-ce-rootless-extras:
  Installed: (none)
  Candidate: 5:30.0.1-1~debian.13~trixie
  Version table:
     5:30.0.1-1~debian.13~trixie 500
        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages
"""


def test_policy_output_is_read_per_package() -> None:
    found = parse_policy(POLICY)
    engine = found["docker-ce"]
    assert engine.installed == "5:29.1.2-1~debian.13~trixie"
    assert engine.candidate == "5:30.0.1-1~debian.13~trixie"
    assert [v for v, _ in engine.versions][:2] == ["5:30.0.1-1~debian.13~trixie",
                                                   "5:29.1.4-1~debian.13~trixie"]
    assert found["docker-ce-rootless-extras"].installed is None
    # Only in dpkg's status file: it cannot be downloaded again.
    assert not found["containerd.io"].downloadable("1.7.27-1")
    assert found["docker-ce"].downloadable("5:29.1.2-1~debian.13~trixie")


def test_each_package_stays_within_its_major() -> None:
    """The Engine moves to the newest 29.x, and containerd.io 1.7 is not
    moved to 2.x: each newer major is reported, never planned."""
    result = plan(parse_policy(POLICY))
    assert result.changes == {
        "docker-ce": ("5:29.1.2-1~debian.13~trixie", "5:29.1.4-1~debian.13~trixie"),
        "docker-ce-cli": ("5:29.1.2-1~debian.13~trixie", "5:29.1.4-1~debian.13~trixie"),
    }
    assert result.new_majors == {"docker-ce": "5:30.0.1-1~debian.13~trixie",
                                 "docker-ce-cli": "5:30.0.1-1~debian.13~trixie",
                                 "containerd.io": "2.2.1-1~debian.13~trixie"}
    assert result.major_command() == ("apt-get install --only-upgrade containerd.io "
                                      "docker-ce docker-ce-cli")


def test_a_plugin_major_is_held_too() -> None:
    old = ("docker-compose-plugin:\n  Installed: 2.40.3-1~debian.13~trixie\n"
           "  Candidate: 2.40.3-1~debian.13~trixie\n  Version table:\n")
    new = ("docker-compose-plugin:\n  Installed: 2.40.3-1~debian.13~trixie\n"
           "  Candidate: 5.8.1-1~debian.13~trixie\n  Version table:\n"
           "     5.8.1-1~debian.13~trixie 500\n"
           "        500 https://download.docker.com/linux/debian trixie/stable amd64 Packages\n")
    assert old in POLICY
    result = plan(parse_policy(POLICY.replace(old, new)))
    assert "docker-compose-plugin" not in result.changes
    assert result.new_majors["docker-compose-plugin"] == "5.8.1-1~debian.13~trixie"


def test_nothing_newer_in_the_series_leaves_a_package_as_it_is() -> None:
    result = plan(parse_policy(POLICY))
    assert "containerd.io" not in result.changes and "docker-compose-plugin" not in result.changes


@pytest.mark.parametrize("version, expected", [
    ("5:29.1.3-1~debian.13~trixie", 29), ("28.5.2", 28), ("1.7.27-1", 1)])
def test_major_reads_the_upstream_version(version: str, expected: int) -> None:
    assert major(version) == expected


def test_an_unreadable_version_is_an_error() -> None:
    with pytest.raises(PackageQueryError):
        major("5:latest")
