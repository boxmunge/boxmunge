# SPDX-License-Identifier: Apache-2.0
"""What a cut rehearsal left on the Docker host is found by the labels real
Docker prints for a container, a network and a volume, and only that goes."""
from __future__ import annotations

import subprocess
import uuid
from functools import partial

import pytest

from boxmunge.docker import COMPOSE_PROJECT_LABEL
from boxmunge.recovery import SUFFIX, cleanup

pytestmark = pytest.mark.integration

LISTINGS = (["ps", "--all"], ["network", "ls"], ["volume", "ls"])


def docker(*args: str, check: bool = True) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120,
                          check=check).stdout.strip()


def make(request: pytest.FixtureRequest, run: str, compose_project: str) -> list[str]:
    """A container, a network and a volume with these labels; their full ids.
    Each is down for removal, by its name, before it is made: whatever stops
    the test, and wherever, no removal waits on another."""
    labels = ["--label", f"{cleanup.LABEL}={run}",
              "--label", f"{COMPOSE_PROJECT_LABEL}={compose_project}"]
    name = f"rhstray{uuid.uuid4().hex[:12]}"
    made = []
    for remove, create in (
            (["rm", "--force"], ["create", "--name", name, *labels, "alpine:3.20", "true"]),
            (["network", "rm"], ["network", "create", "--internal", *labels, name]),
            (["volume", "rm"], ["volume", "create", *labels, name])):
        request.addfinalizer(partial(docker, *remove, name, check=False))
        made.append(docker(*create))
    return made


@pytest.fixture
def run(monkeypatch) -> str:
    """The label of this test's run. The sweep looks at the whole Docker host,
    and `paths` knows none of the rehearsals going there, so to it they would
    all be strays: it is given this run's alone."""
    label = f"rhtest{uuid.uuid4().hex[:8]}/{uuid.uuid4().hex[:16]}"
    strays = cleanup.strays
    monkeypatch.setattr(cleanup, "strays", lambda paths: [
        stray for stray in strays(paths) if stray[2] == label])
    return label


def test_what_strayed_from_a_run_goes_and_what_only_has_its_label_stays(
        paths, run, request) -> None:
    project = run.partition("/")[0]

    def on_the_host() -> list[list[str]]:
        return [docker(*listing, "--quiet", *([] if listing[0] == "volume" else ["--no-trunc"]),
                       "--filter", f"label={cleanup.LABEL}={run}").split() for listing in LISTINGS]

    strays = make(request, run, project + SUFFIX)
    # The label of a rehearsal on something of another Compose project. The
    # tab would split a listing that did not print each label as JSON.
    others = make(request, run, f"{project}\t{project}{SUFFIX}")
    assert [sorted(found) for found in on_the_host()] == [
        sorted(pair) for pair in zip(strays, others)]

    found = [what for _removal, what, _run in cleanup.strays(paths)]
    assert len(found) == len(strays)
    assert all(full.startswith(what) for full, what in zip(strays, found)), (strays, found)

    assert cleanup.sweep(paths) == [run]
    assert on_the_host() == [[other] for other in others]
    assert cleanup.sweep(paths) == []
