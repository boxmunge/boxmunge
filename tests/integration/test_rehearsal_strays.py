# SPDX-License-Identifier: Apache-2.0
"""What a cut rehearsal left on the Docker host is found by the labels real
Docker prints for a container, a network and a volume, and only that goes."""
from __future__ import annotations

import subprocess
import uuid

import pytest

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.recovery import SUFFIX, cleanup

pytestmark = pytest.mark.integration

LISTINGS = (["ps", "--all"], ["network", "ls"], ["volume", "ls"])
REMOVALS = (["rm", "--force"], ["network", "rm"], ["volume", "rm"])


def docker(*args: str, check: bool = True) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120,
                          check=check).stdout.strip()


def make(run: str, compose_project: str) -> list[str]:
    """A container, a network and a volume with these labels; their full ids."""
    labels = ["--label", f"{cleanup.LABEL}={run}",
              "--label", f"{COMPOSE_PROJECT_LABEL}={compose_project}"]
    name = f"rhstray{uuid.uuid4().hex[:12]}"
    return [docker("create", *labels, "alpine:3.20", "true"),
            docker("network", "create", "--internal", *labels, name),
            docker("volume", "create", *labels, name)]


def test_what_strayed_from_a_run_goes_and_what_only_has_its_label_stays(paths) -> None:
    project = f"rhtest{uuid.uuid4().hex[:8]}"
    run = f"{project}/{uuid.uuid4().hex[:16]}"

    def on_the_host() -> list[list[str]]:
        return [docker(*listing, "--quiet", *([] if listing[0] == "volume" else ["--no-trunc"]),
                       "--filter", f"label={cleanup.LABEL}={run}").split() for listing in LISTINGS]

    made: list[list[str]] = []
    try:
        strays = make(run, project + SUFFIX)
        made.append(strays)
        # The label of a rehearsal on something of another Compose project. The
        # tab would split a listing that did not print each label as JSON.
        others = make(run, f"{project}\t{project}{SUFFIX}")
        made.append(others)
        assert [sorted(found) for found in on_the_host()] == [
            sorted(pair) for pair in zip(strays, others)]

        found = [what for _removal, what, of_run in cleanup.strays(paths) if of_run == run]
        assert len(found) == len(strays)
        assert all(full.startswith(what) for full, what in zip(strays, found)), (strays, found)

        assert run in cleanup.sweep(paths)
        assert on_the_host() == [[other] for other in others]
        assert run not in cleanup.sweep(paths)
    finally:
        for ids in made:
            for removal, what in zip(REMOVALS, ids):
                docker(*removal, what, check=False)
