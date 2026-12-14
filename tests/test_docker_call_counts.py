# SPDX-License-Identifier: Apache-2.0
"""What each lifecycle operation asks of Docker (deep review E-1 to E-4, E-7).

A `docker compose config` costs 0.3 to 0.8 s on a VPS, and an upgrade pays
a production start for every project. These pin the counts per operation:
a change that resolves a model once more fails here, and the failure lists
every resolution with the functions that asked for it.

The unit tier builds no images (conftest stubs prepare_release_users, with
its pulls, builds and resolutions), so a deploy, stage or promote costs
more on a box than is counted here.
"""
from __future__ import annotations

import os
import subprocess
from unittest.mock import patch

import pytest

from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.pause_cmd import run_pause
from boxmunge.commands.promote_cmd import run_promote
from boxmunge.commands.restore import run_restore
from boxmunge.commands.resume_cmd import run_resume
from boxmunge.commands.stage_cmd import run_stage
from boxmunge.compose_guard import compose_up_checked
# Bound at collection, before conftest's autouse fake replaces the module's.
from boxmunge.docker_containers import fleet_containers as real_fleet_containers
from boxmunge.project_registry import add_project
from tests.bundle_helpers import manifest_text, place_bundle
from tests.docker_call_counter import DockerCalls, docker_calls
from tests.fake_system_container import FakeSystemContainer
from tests.snapshot_signing_helpers import sign_snapshot, signing_box
from tests.stage_helpers import V1, V2

SNAPSHOT = "myapp-2026-03-29T020000.tar.gz.age"


def _expect(seen: DockerCalls, *, compose_config: int, docker_info: int, other: int) -> None:
    expected = {"compose config": compose_config, "docker info": docker_info, "other": other}
    assert seen.counts() == expected, "\n".join([
        f"expected {expected}, counted {seen.counts()}",
        *(f"  compose config {c}" for c in seen.compose_config),
        *(f"  docker info: {c}" for c in seen.docker_info),
        *(f"  other: {c[:100]}" for c in seen.other),
    ])


@pytest.fixture
def box(paths, tmp_path, monkeypatch):
    """A registered project with two bundles in the inbox."""
    monkeypatch.setattr("boxmunge.bundle.BUNDLE_SCRATCH", tmp_path)
    paths.config_file.write_text("hostname: t\n")
    add_project("myapp", paths)
    place_bundle(paths, timestamp=V1, files={"VERSION": "v1\n"})
    place_bundle(paths, timestamp=V2, files={"VERSION": "v2\n"})
    return paths


@pytest.fixture
def deployed(box):
    with docker_calls():
        assert run_deploy("myapp", box, ref=V1) == 0
    return box


def test_a_production_start(deployed) -> None:
    """What an upgrade's restart, a recover or a timer's start costs."""
    with docker_calls() as seen:
        compose_up_checked(deployed, "myapp", component="recover",
                           compose_files=["compose.yml", "compose.boxmunge.yml"])
    _expect(seen, compose_config=2, docker_info=1, other=4)


def test_a_bundle_deploy(deployed) -> None:
    with docker_calls() as seen:
        assert run_deploy("myapp", deployed, ref=V2) == 0
    _expect(seen, compose_config=7, docker_info=3, other=12)


def test_a_first_deploy_costs_what_a_redeploy_does(box) -> None:
    with docker_calls() as seen:
        assert run_deploy("myapp", box, ref=V1) == 0
    _expect(seen, compose_config=7, docker_info=3, other=12)


def test_stage_then_promote(deployed) -> None:
    with docker_calls() as seen:
        assert run_stage("myapp", deployed, ref=V2) == 0
    _expect(seen, compose_config=17, docker_info=6, other=5)
    with docker_calls() as seen:
        assert run_promote("myapp", deployed) == 0
    # Staging's guarded stop lists container IDs/service labels and runs
    # config --services; both calls count as "other" in this counter.
    _expect(seen, compose_config=10, docker_info=3, other=17)


def test_resume(deployed) -> None:
    with docker_calls():
        assert run_pause("myapp", deployed, yes=True, no_snapshot=True) == 0
    with docker_calls() as seen:
        assert run_resume("myapp", deployed, yes=True, skip_security_checks=True) == 0
    # Without its pull too, the resume reads the services (one compose config
    # and the project's containers) to refuse an approved image not on the box.
    _expect(seen, compose_config=4, docker_info=1, other=12)


def _restore(box, monkeypatch, while_restoring=lambda: None) -> tuple[int, DockerCalls]:
    """Stop, start the backup service, restore into it, start everything.
    `while_restoring` runs once the backup service is up."""
    place_bundle(box, timestamp=V1, files={
        "manifest.yml": manifest_text(backup="db-dump"),
        "dump.sh": "#!/bin/sh\n", "restore.sh": "#!/bin/sh\n"})
    with docker_calls():
        assert run_deploy("myapp", box, ref=V1) == 0
    box.project_backups("myapp").mkdir(exist_ok=True)
    (box.project_backups("myapp") / SNAPSHOT).write_bytes(b"encrypted")
    sign_snapshot(signing_box(box), "myapp", SNAPSHOT)
    box.backup_key.parent.mkdir(parents=True, exist_ok=True)
    box.backup_key.write_text("# public key: age1test\nAGE-SECRET-KEY-1TEST\n")

    def age(cmd, stdin=None, stdout=None):
        # Read the snapshot to its end, as age does: a reader that closes the
        # pipe early makes the feed incomplete, and restore refuses that.
        while os.read(stdin, 65536):
            pass
        os.write(stdout, b"a dump")
        return subprocess.CompletedProcess(cmd, 0)

    def answer(cmd, stdout=None, **_kw):
        if cmd[:2] == ["docker", "inspect"]:
            while_restoring()
            return "running healthy"
        if "exec" in cmd and hasattr(stdout, "write"):
            stdout.write(b"current data")   # the safety snapshot's dump
        return None

    FakeSystemContainer(box, handler=age).install(monkeypatch)
    with patch("boxmunge.commands.restore.time.sleep"), docker_calls(answer) as seen:
        return run_restore("myapp", box, snapshot=SNAPSHOT, yes=True), seen


def test_restore(box, monkeypatch) -> None:
    rc, seen = _restore(box, monkeypatch)
    assert rc == 0
    # Restore's guarded stop lists container IDs/service labels and runs
    # config --services; both calls count as "other" in this counter.
    _expect(seen, compose_config=2, docker_info=1, other=15)


# -- one check, later starts: what changed in between is still refused --------

def _rewrite_compose(paths) -> None:
    compose = paths.project_dir("myapp") / "compose.yml"
    compose.write_text(compose.read_text() + "    privileged: true\n")


def test_a_file_changed_while_restore_ran_the_backup_service_refuses_the_last_start(
        box, monkeypatch, capsys) -> None:
    """The backup service's container runs between restore's check and its
    last start. That start runs on the check only while every file is as
    the check read it; here it checks in full and refuses."""
    rc, seen = _restore(box, monkeypatch, while_restoring=lambda: _rewrite_compose(box))
    assert rc == 1
    assert "Refused to start myapp" in capsys.readouterr().err
    assert len(seen.other_matching("compose", " up ")) == 1     # the backup service's


def test_a_file_changed_during_resumes_pull_refuses_the_start(deployed, capsys) -> None:
    with docker_calls():
        assert run_pause("myapp", deployed, yes=True, no_snapshot=True) == 0

    def pull_window(*_a, **_k):
        _rewrite_compose(deployed)
        return {}, ()

    with patch("boxmunge.commands.resume_cmd._services_to_pull", pull_window), \
            docker_calls() as seen:
        assert run_resume("myapp", deployed, yes=True) == 1
    assert "Refused to start myapp" in capsys.readouterr().err
    assert not seen.other_matching("compose", " up ")


@pytest.fixture
def fleet(tmp_path, fake_containers):
    """The dev fixture box (four projects and Caddy), each target with an
    approved registry service and its containers, so every view checks
    every target for digest drift."""
    from datetime import datetime, timezone

    from boxmunge.api.dev.fixture import make_fixture
    from boxmunge.docker_containers import LocalImage
    from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, update_ledger

    now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
    paths = make_fixture(tmp_path / "box", now=now)
    for n, target in enumerate(("caddy", "billing", "blog", "shop", "wiki")):
        service = "caddy" if target == "caddy" else "web"
        digest, image = "sha256:" + f"{n:x}" * 64, "sha256:" + f"{n + 5:x}" * 64
        entry = Entry(ref="nginx:1", repository="docker.io/library/nginx",
                      approved=Approval(digest, "deploy", now), image_id=image, seen=(),
                      last_failed=None, verified=None)
        update_ledger(paths, target, lambda _, t=target, s=service, e=entry: Ledger(t, {s: e}, {}))
        fake_containers.images[f"docker.io/library/nginx@{digest}"] = LocalImage(image, ())
        fake_containers.run(target, service, image)
        fake_containers.run(target, service, image, running=False)
    return paths


def test_status_reads_the_fleets_containers_once(fleet) -> None:
    from boxmunge.commands.status import collect_status
    with docker_calls() as seen:
        rows = collect_status(fleet).rows
    assert [r["supply_chain_error"] for r in rows] == [None] * len(rows)
    _expect(seen, compose_config=0, docker_info=0, other=1)
    assert seen.other == ["query fleet_containers"]


def test_the_security_and_supply_chain_fleet_views_read_the_containers_once(fleet) -> None:
    from datetime import datetime, timezone

    from boxmunge.supply_chain.views import fleet_view
    with docker_calls() as seen:
        view = fleet_view(fleet, datetime.now(timezone.utc))
    assert view["unreadable"] == [] and len(view["targets"]) == 5
    _expect(seen, compose_config=0, docker_info=0, other=1)
    assert seen.other == ["query fleet_containers"]


def test_fleet_containers_is_three_docker_calls_for_any_number_of_projects(
        monkeypatch) -> None:
    import json
    from types import SimpleNamespace

    from boxmunge import docker_containers
    image = "sha256:" + "a" * 64
    docs = [{"Id": f"c{n}", "Name": f"/p{n}-web-1", "Image": image,
             "Config": {"Image": "nginx:1", "Labels": {
                 "com.docker.compose.project": f"p{n}",
                 "com.docker.compose.service": "web",
                 "com.docker.compose.oneoff": "False",
                 "com.docker.compose.config-hash": "abc",
                 "com.docker.compose.container-number": "1",
                 "com.docker.compose.project.working_dir": f"/opt/projects/p{n}"}},
             "State": {"Running": True}, "HostConfig": {}} for n in range(6)]
    calls = []

    def run(cmd, **_k):
        calls.append(cmd[:3])
        if cmd[1] == "ps":
            return SimpleNamespace(returncode=0, stdout="\n".join(d["Id"] for d in docs),
                                   stderr="")
        if cmd[1] == "container":
            return SimpleNamespace(returncode=0, stdout=json.dumps(docs), stderr="")
        return SimpleNamespace(returncode=0, stdout=json.dumps(
            [{"Id": image, "RepoDigests": []}]), stderr="")
    monkeypatch.setattr(docker_containers, "_run", run)
    fleet = real_fleet_containers()
    assert sorted(fleet.by_project) == [f"p{n}" for n in range(6)]
    assert calls == [["docker", "ps", "-a"], ["docker", "container", "inspect"],
                     ["docker", "image", "inspect"]]
