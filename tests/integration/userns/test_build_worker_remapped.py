# SPDX-License-Identifier: Apache-2.0
"""A project's build worker on a remapped daemon runs as the boxmunge-build
account's ids inside the remapped range, and its build steps keep every other
container id (privileged dind job only).

The tmpfs runtime directory owned by the account, newuidmap over the split
subordinate ranges (1..X-1 and X+1..65535), and a cache volume whose root the
one-shot chowns are proved here on a real remapped daemon; the unit tests
only see the docker argv."""
from __future__ import annotations

import json
import subprocess
import uuid

import pytest

from boxmunge import project_builder
from boxmunge.build_account import ACCOUNT, worker_ids
from boxmunge.build_cache import CACHE_LABEL, cache_name
from boxmunge.build_local_images import contexts
from boxmunge.docker_run import run
from tests.integration.userns.conftest import USERNS_DIND
from tests.integration.userns.dockerd import BUSYBOX

pytestmark = USERNS_DIND


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture(scope="module")
def account():
    """The account install makes (bootstrap/build-worker-user.sh)."""
    if subprocess.run(["id", ACCOUNT], capture_output=True).returncode != 0:
        subprocess.run(["useradd", "--system", "--user-group", "--no-create-home", "--home-dir",
                        "/nonexistent", "--shell", "/sbin/nologin", ACCOUNT], check=True)
    return worker_ids()


def test_a_remapped_worker_runs_as_the_account_inside_the_range(remapped_daemon, account) -> None:
    uid, gid = account
    project = f"bmbw{uuid.uuid4().hex[:8]}"
    tag = f"boxmunge.invalid/{project}/web:test"
    try:
        with project_builder.session(project) as builder, contexts({"base": BUSYBOX}) as (_, exported):
            worker = json.loads(_docker("container", "inspect", project_builder.worker_name(project)))[0]
            assert worker["Config"]["User"] == f"{uid}:{gid}"
            with open(f"/proc/{worker['State']['Pid']}/status", encoding="ascii") as f:
                ids = dict(line.split(":", 1) for line in f if line.startswith(("Uid", "Gid")))
            assert ids["Uid"].split()[0] == str(remapped_daemon + uid)
            assert ids["Gid"].split()[0] == str(remapped_daemon + gid)
            # A step's root is the account, its other ids every other container id;
            # one may chown to nobody and run as a user above the account's uid.
            content = ("FROM base\n"
                       "RUN cat /proc/self/uid_map > /uid_map && touch /owned && chown 65534:65534 /owned\n"
                       "USER 60001:60001\n"
                       "RUN id -u > /tmp/high\n")
            run(["docker", "buildx", "build", "--load", "--build-context", "base=" + exported["base"],
                 "-t", tag, "-"], capture=True, input=content, timeout=300, builder=builder)
        uid_map = [line.split() for line in _docker("run", "--rm", "--network", "none", tag,
                                                     "cat", "/uid_map").splitlines()]
        assert uid_map[0] == ["0", str(uid), "1"]
        assert ["1", "1", str(uid - 1)] in uid_map and [str(uid), str(uid + 1), str(65535 - uid)] in uid_map
        assert _docker("run", "--rm", "--network", "none", tag, "stat", "-c", "%u:%g", "/owned") == "65534:65534"
        assert _docker("run", "--rm", "--network", "none", tag, "cat", "/tmp/high") == "60001"
        cache = json.loads(_docker("volume", "inspect", cache_name(project)))[0]
        assert cache["Labels"][CACHE_LABEL] == f"{uid}:{gid}:remapped"
        root = _docker("run", "--rm", "--network", "none", "-v", f"{cache_name(project)}:/c:ro",
                       BUSYBOX, "stat", "-c", "%u:%g", "/c")
        assert root == f"{uid}:{gid}"
    finally:
        project_builder.remove(project)
        subprocess.run(["docker", "image", "rm", "-f", tag], capture_output=True)
