# SPDX-License-Identifier: Apache-2.0
"""Container discovery by Compose labels (docker_containers)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from boxmunge import docker_containers
from boxmunge.docker_run import DockerError

# Bound at import: conftest's fake_containers replaces the module attributes.
project_containers = docker_containers.project_containers
local_image = docker_containers.local_image
start_states = docker_containers.start_states
running_without_image = docker_containers.running_without_image
fleet_containers = docker_containers.fleet_containers
container_readers = (docker_containers.container_bind_sources, docker_containers.container_mounts,
                     docker_containers.container_users)

_IMG = "sha256:" + "a" * 64


def _container(name, service, *, image=_IMG, running=True, health=None, oneoff=False,
               restart="unless-stopped"):
    labels = {"com.docker.compose.project": "demo", "com.docker.compose.service": service,
              "com.docker.compose.oneoff": "False", "com.docker.compose.config-hash": "abc",
              "com.docker.compose.container-number": "1",
              "com.docker.compose.project.working_dir": "/opt/boxmunge/projects/demo"}
    if oneoff:
        labels["com.docker.compose.oneoff"] = "True"
        del labels["com.docker.compose.container-number"]
    state = {"Running": running, "ExitCode": 0}
    if health:
        state["Health"] = {"Status": health}
    return {"Name": f"/{name}", "Image": image,
            "Config": {"Labels": labels, "Image": f"example/{service}:1"}, "State": state,
            "HostConfig": {"RestartPolicy": {"Name": restart}}}


@pytest.fixture
def daemon(monkeypatch):
    """Answers docker ps / container inspect / image inspect from a dict."""
    state = {"containers": [], "images": {_IMG: ["busybox@sha256:" + "b" * 64]}, "calls": [], "image_labels": {}}

    def run(cmd, capture=False, check=True, **kwargs):
        state["calls"].append(cmd)
        out = MagicMock(returncode=0, stderr="")
        if cmd[:2] == ["docker", "ps"]:
            out.stdout = "\n".join(c["Name"].lstrip("/") for c in state["containers"])
        elif cmd[:3] == ["docker", "container", "inspect"]:
            out.stdout = json.dumps(state["containers"])
        else:
            # As the CLI does: what it found on stdout, an error per missing ID.
            out.stdout = json.dumps([{"Id": i, "RepoDigests": d,
                                      "Config": {"Labels": state["image_labels"].get(i)}}
                                     for i, d in state["images"].items() if i in cmd])
            missing = [i for i in cmd[3:] if i not in state["images"]]
            out.stderr = "".join(f"Error response from daemon: No such image: {i}\n"
                                 for i in missing)
            out.returncode = 1 if missing else 0
            if missing and check:
                raise DockerError(out.stderr)
        return out

    monkeypatch.setattr(docker_containers, "_run", run)
    return state


def test_containers_are_listed_by_project_label_whatever_their_names(daemon):
    daemon["containers"] = [_container("my-custom-web", "web", health="healthy"),
                            _container("demo-worker-2", "worker", running=False)]
    found = project_containers("demo")
    assert daemon["calls"][0][:3] == ["docker", "ps", "-a"]
    assert "label=com.docker.compose.project=demo" in daemon["calls"][0]
    assert [(c.name, c.service, c.running, c.health) for c in found] == [
        ("demo-worker-2", "worker", False, None), ("my-custom-web", "web", True, "healthy")]


def test_image_identity_and_display_reference_are_kept_apart(daemon):
    daemon["containers"] = [_container("demo-web-1", "web")]
    (web,) = project_containers("demo")
    assert web.image_id == _IMG
    assert web.image_ref == "busybox@sha256:" + "b" * 64


def test_a_locally_built_image_is_named_by_its_id(daemon):
    daemon["images"] = {_IMG: []}
    daemon["containers"] = [_container("demo-web-1", "web")]
    (web,) = project_containers("demo")
    assert web.image_ref == _IMG


def test_a_one_shot_that_exited_zero_finished_cleanly(daemon):
    daemon["containers"] = [_container("demo-migrate-1", "migrate", running=False, restart="no"),
                            _container("demo-web-1", "web", running=False)]
    migrate, web = project_containers("demo")
    assert (migrate.exit_code, migrate.finished_cleanly) == (0, True)
    # Exited 0 but its policy would restart it: not a finished one-shot.
    assert not web.finished_cleanly


def test_one_off_containers_are_marked(daemon):
    daemon["containers"] = [_container("demo-web-run-1", "web", oneoff=True)]
    (run,) = project_containers("demo")
    assert run.oneoff


def test_no_containers_is_an_empty_list(daemon):
    assert project_containers("demo") == []


def test_a_container_without_a_service_label_fails_loudly(daemon):
    stray = _container("stray", "web")
    del stray["Config"]["Labels"]["com.docker.compose.service"]
    daemon["containers"] = [stray]
    with pytest.raises(DockerError, match="stray"):
        project_containers("demo")


_GONE = "sha256:" + "c" * 64


def _gone(name, service, **kwargs):
    container = _container(name, service, image=_GONE, **kwargs)
    container["Config"]["Image"] = f"boxmunge.invalid/demo/{service}"
    return container


def test_a_container_whose_image_is_gone_fails_saying_what_to_do(daemon):
    """On the containerd image store a build that replaces the image a name
    points at can take a running container's image away with it."""
    daemon["containers"] = [_container("demo-db-1", "db"), _gone("demo-web-1", "web")]
    with pytest.raises(DockerError) as raised:
        project_containers("demo")
    text = str(raised.value)
    assert "demo-web-1" in text and _GONE in text and "boxmunge.invalid/demo/web" in text
    assert "no longer has" in text and "prod-deploy demo --redeploy" in text
    assert "demo-db-1" not in text


def test_running_without_image_names_the_containers_to_recreate(daemon):
    daemon["containers"] = [_container("demo-db-1", "db"), _gone("demo-web-1", "web"),
                            _gone("demo-web-2", "web"),
                            _gone("demo-migrate-1", "migrate", running=False, restart="no"),
                            _gone("demo-web-run-1", "web", oneoff=True)]
    assert running_without_image("demo") == {
        "web": ["demo-web-1", "demo-web-2"]}


def test_running_without_image_of_a_project_without_containers_is_empty(daemon):
    assert running_without_image("demo") == {}


def test_an_image_inspect_failure_other_than_a_missing_image_raises(daemon, monkeypatch):
    daemon["containers"] = [_container("demo-web-1", "web")]
    real = docker_containers._run

    def run(cmd, capture=False, check=True, **kwargs):
        if cmd[:3] == ["docker", "image", "inspect"]:
            return MagicMock(returncode=1, stdout="", stderr="Cannot connect to the daemon\n")
        return real(cmd, capture=capture, check=check, **kwargs)
    monkeypatch.setattr(docker_containers, "_run", run)
    for reader in (project_containers, running_without_image, start_states,
                   *container_readers, writable_binds_held):
        with pytest.raises(DockerError, match="Cannot connect"):
            reader("demo")


@pytest.mark.parametrize("answer", [(1, "[]", ""), (0, "", ""), (0, "[]", ""),
                                    (1, "[]", "Error response from daemon: No such image: x\n")],
                         ids=["failed, said nothing", "no output", "described nothing",
                              "another image missing"])
def test_an_image_counts_as_gone_only_when_docker_says_so(daemon, monkeypatch, answer):
    """Otherwise a start would recreate every running container."""
    daemon["containers"] = [_container("demo-web-1", "web")]
    rc, out, err = answer
    real = docker_containers._run

    def run(cmd, capture=False, check=True, **kwargs):
        if cmd[:3] == ["docker", "image", "inspect"]:
            return MagicMock(returncode=rc, stdout=out, stderr=err)
        return real(cmd, capture=capture, check=check, **kwargs)
    monkeypatch.setattr(docker_containers, "_run", run)
    for reader in (project_containers, running_without_image, start_states,
                   *container_readers, writable_binds_held):
        with pytest.raises(DockerError):
            reader("demo")


@pytest.mark.parametrize("image", [None, "", "nginx:1.27"], ids=["absent", "empty", "a name"])
def test_a_container_without_an_image_id_fails_naming_it(daemon, image):
    """Never counted as one whose image is gone, which a start would recreate."""
    stray = _container("demo-web-1", "web")
    if image is None:
        del stray["Image"]
    else:
        stray["Image"] = image
    daemon["containers"] = [_container("demo-db-1", "db"), stray]
    for listing in (project_containers, running_without_image):
        with pytest.raises(DockerError, match="container demo-web-1: docker reports image"):
            listing("demo")


def test_docker_failure_is_not_an_empty_answer(monkeypatch):
    def run(cmd, capture=False, **kwargs):
        raise DockerError("Cannot connect to the Docker daemon")
    monkeypatch.setattr(docker_containers, "_run", run)
    with pytest.raises(DockerError):
        project_containers("demo")


def test_start_states_say_who_runs_and_when_each_last_started(daemon):
    web, never = _container("demo-web-1", "web", running=False), _container("demo-db-1", "db")
    web["State"]["StartedAt"] = "2026-10-01T12:00:00.123456789Z"
    never["State"]["StartedAt"] = "0001-01-01T00:00:00Z"
    daemon["containers"] = [web, never]
    assert start_states("demo") == {
        "demo-web-1": docker_containers.StartState(
            "web", False, datetime(2026, 10, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)),
        "demo-db-1": docker_containers.StartState(
            "db", True, datetime(1, 1, 1, tzinfo=timezone.utc))}


def test_start_states_of_no_containers_are_empty(daemon):
    assert start_states("demo") == {}
    assert "label=com.docker.compose.project=demo" in daemon["calls"][0]


def test_an_unreadable_start_time_fails_loudly(daemon):
    web = _container("demo-web-1", "web")
    web["State"]["StartedAt"] = "yesterday"
    daemon["containers"] = [web]
    with pytest.raises(DockerError, match="yesterday"):
        start_states("demo")


def _completed(returncode: int, stdout: str = "", stderr: str = "") -> MagicMock:
    result = MagicMock()
    result.returncode, result.stdout, result.stderr = returncode, stdout, stderr
    return result


def test_local_image_names_the_image_a_ref_points_at(monkeypatch):
    out = json.dumps([{"Id": _IMG, "RepoDigests": ["nginx@sha256:" + "c" * 64]}])
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(0, out))
    image = local_image("nginx:1")
    assert image.image_id == _IMG and image.image_ref == "nginx@sha256:" + "c" * 64


def test_absent_local_image_is_none(monkeypatch):
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(
        1, stderr="Error response from daemon: No such image: x:1"))
    assert local_image("x:1") is None


def test_other_local_image_failures_raise(monkeypatch):
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(
        1, stderr="Cannot connect to the Docker daemon"))
    with pytest.raises(DockerError, match="Cannot connect"):
        local_image("x:1")



def test_a_container_names_the_reference_it_was_created_from(daemon):
    container = _container("demo-db-1", "db")
    daemon["containers"] = [container]
    assert project_containers("demo")[0].created_from == "example/db:1"
    del container["Config"]["Image"]
    with pytest.raises(DockerError, match="Config.Image None"):
        project_containers("demo")


def test_a_docker_paused_container_still_runs_its_image(daemon):
    paused = _container("demo-db-1", "db")
    paused["State"]["Paused"] = True
    daemon["containers"] = [paused]
    assert project_containers("demo")[0].running


writable_binds_held = docker_containers.writable_binds_held


def _with_mounts(name, service, status, mounts):
    doc = _container(name, service, running=status == "running")
    doc["State"]["Status"] = status
    doc["Mounts"] = mounts
    return doc


def _bind(source, rw=True):
    return {"Type": "bind", "Source": source, "Destination": "/x", "RW": rw}


def test_writable_binds_held_lists_live_containers_read_write_binds(daemon):
    daemon["containers"] = [
        _with_mounts("demo-web-1", "web", "running",
                     [_bind("/p/tools"), _bind("/p/conf", rw=False),
                      {"Type": "volume", "Name": "v", "RW": True}]),
        _with_mounts("demo-worker-1", "worker", "restarting", [_bind("/p/cache")]),
        _with_mounts("demo-old-1", "old", "exited", [_bind("/p/old")]),
        _with_mounts("demo-new-1", "new", "created", [_bind("/p/new")]),
    ]
    assert writable_binds_held("demo") == [
        docker_containers.HeldBind("web", "demo-web-1", "/p/tools"),
        docker_containers.HeldBind("worker", "demo-worker-1", "/p/cache")]
    assert "label=com.docker.compose.project=demo" in daemon["calls"][0]


def test_writable_binds_held_refuses_a_state_it_does_not_name(daemon):
    daemon["containers"] = [_with_mounts("demo-web-1", "web", "zombie", [])]
    with pytest.raises(DockerError, match="demo-web-1: docker reports state 'zombie'"):
        writable_binds_held("demo")


def test_writable_binds_held_of_a_project_without_containers_is_empty(daemon):
    assert writable_binds_held("demo") == []


def test_writable_binds_held_does_not_list_again_for_an_unknown_state(daemon):
    daemon["containers"] = [_with_mounts("demo-web-1", "web", "zombie", [])]
    with pytest.raises(DockerError, match="state 'zombie'"):
        writable_binds_held("demo")
    assert len(daemon["calls"]) == 3


def test_writable_binds_held_does_not_list_again_after_a_timeout(daemon, monkeypatch):
    daemon["containers"] = [_with_mounts("demo-web-1", "web", "running", [_bind("/p/t")])]
    _inspect_fails(daemon, monkeypatch, times=1, error="docker container inspect timed out")
    with pytest.raises(DockerError, match="timed out"):
        writable_binds_held("demo")
    assert len(daemon["calls"]) == 1  # the ps; the failed inspect never reached it


def _inspect_fails(daemon, monkeypatch, times, error="Error: No such container: abc"):
    real, failed = docker_containers._run, []

    def run(cmd, capture=False, check=True, **kwargs):
        if cmd[:3] == ["docker", "container", "inspect"] and len(failed) < times:
            failed.append(cmd)
            raise DockerError(error)
        return real(cmd, capture=capture, check=check, **kwargs)
    monkeypatch.setattr(docker_containers, "_run", run)


def test_writable_binds_held_lists_again_once_when_a_container_goes_meanwhile(
        daemon, monkeypatch):
    daemon["containers"] = [_with_mounts("demo-web-1", "web", "running", [_bind("/p/t")])]
    _inspect_fails(daemon, monkeypatch, times=1)
    assert [b.source for b in writable_binds_held("demo")] == ["/p/t"]


def test_writable_binds_held_fails_naming_both_attempts(daemon, monkeypatch):
    daemon["containers"] = [_with_mounts("demo-web-1", "web", "running", [_bind("/p/t")])]
    _inspect_fails(daemon, monkeypatch, times=2)
    with pytest.raises(DockerError, match="failed twice.*removed between its listing"):
        writable_binds_held("demo")


@pytest.mark.parametrize("label", ["oneoff", "config-hash", "container-number", "project.working_dir"])
def test_containers_without_compose_creation_metadata_are_not_members(daemon, label):
    doc = _container("plain", "web")
    del doc["Config"]["Labels"]["com.docker.compose." + label]
    daemon["containers"] = [doc]
    assert project_containers("demo") == []
    assert running_without_image("demo") == {}
    assert start_states("demo") == {}
    assert writable_binds_held("demo") == []


@pytest.mark.parametrize("label", ["config-hash", "oneoff", "container-number", "project.working_dir", "custom"])
def test_images_leave_container_creation_labels_to_compose(daemon, label):
    daemon["containers"] = [_container("demo-web-1", "web")]
    daemon["image_labels"][_IMG] = {"com.docker.compose." + label: "demo"}
    for listing in (project_containers, running_without_image, start_states, writable_binds_held):
        with pytest.raises(DockerError, match="Remove these labels"):
            listing("demo")


@pytest.mark.parametrize("reader", [local_image, docker_containers.image_facts])
def test_local_images_with_compose_labels_are_refused_before_use(monkeypatch, reader):
    out = json.dumps([{"Id": _IMG, "Config": {"Labels": {"com.docker.compose.config-hash": "abc"}}}])
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(0, out))
    with pytest.raises(DockerError, match="defines reserved Compose container labels"):
        reader("example/web:1")


def test_fleet_membership_drops_containers_without_creation_metadata(daemon):
    plain = _container("plain", "web")
    del plain["Config"]["Labels"]["com.docker.compose.config-hash"]
    daemon["containers"] = [_container("demo-web-1", "web"), plain]
    assert [c.name for c in fleet_containers().of("demo")] == ["demo-web-1"]
    assert len(daemon["calls"]) == 3


def test_fleet_image_label_refusal_is_limited_to_its_project(daemon):
    other = _container("other-web-1", "web", image=_GONE)
    other["Config"]["Labels"]["com.docker.compose.project"] = "other"
    daemon["containers"] = [_container("demo-web-1", "web"), other]
    daemon["images"][_GONE] = []
    daemon["image_labels"][_IMG] = {"com.docker.compose.config-hash": "abc"}
    fleet = fleet_containers()
    assert [c.name for c in fleet.of("other")] == ["other-web-1"]
    with pytest.raises(DockerError, match="Remove these labels"):
        fleet.of("demo")
    assert len(daemon["calls"]) == 3


@pytest.mark.parametrize("reader", container_readers)
def test_container_mount_and_user_readers_require_creation_metadata(daemon, reader):
    plain = _container("plain", "web")
    del plain["Config"]["Labels"]["com.docker.compose.config-hash"]
    daemon["containers"] = [plain]
    assert not reader("demo")


@pytest.mark.parametrize("reader", container_readers)
def test_container_mount_and_user_readers_refuse_image_compose_labels(daemon, reader):
    daemon["containers"] = [_container("demo-web-1", "web")]
    daemon["image_labels"][_IMG] = {"com.docker.compose.config-hash": "abc"}
    with pytest.raises(DockerError, match="Remove these labels"):
        reader("demo")


def test_supply_chain_pull_refuses_image_compose_labels(monkeypatch):
    from boxmunge.supply_chain.gate import PullError, pull_by_digest

    image = {"Id": _IMG, "Config": {"Labels": {"com.docker.compose.oneoff": "False"}}}
    monkeypatch.setattr("boxmunge.docker_run.run", lambda cmd, **kw: _completed(0))
    monkeypatch.setattr(docker_containers, "local_image", local_image)
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **kw: _completed(
        0, json.dumps([image])))
    with pytest.raises(PullError, match="Remove these labels"):
        pull_by_digest("registry.example.test/web@sha256:" + "b" * 64)


def test_compose_build_labels_do_not_replace_container_creation_metadata(daemon):
    daemon["image_labels"][_IMG] = {
        "com.docker.compose.project": "build-project",
        "com.docker.compose.service": "build-service",
        "com.docker.compose.version": "2.40.3"}
    daemon["containers"] = [_container("demo-web-1", "web")]
    assert [c.name for c in project_containers("demo")] == ["demo-web-1"]
    del daemon["containers"][0]["Config"]["Labels"]["com.docker.compose.config-hash"]
    assert project_containers("demo") == []


@pytest.mark.parametrize("reader", [local_image, docker_containers.image_facts])
def test_compose_build_labels_are_accepted_on_images(monkeypatch, reader):
    labels = {"com.docker.compose.project": "demo", "com.docker.compose.service": "web",
              "com.docker.compose.version": "2.40.3"}
    out = json.dumps([{"Id": _IMG, "Config": {"Labels": labels}}])
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(0, out))
    assert reader("example/web:1").image_id == _IMG


def test_live_oneoffs_have_no_container_number_and_still_hold_their_mounts(daemon):
    oneoff = _with_mounts("demo-web-run-1", "web", "running", [_bind("/p/tools")])
    labels = oneoff["Config"]["Labels"]
    labels["com.docker.compose.oneoff"] = "True"
    del labels["com.docker.compose.container-number"]
    daemon["containers"] = [oneoff]
    assert project_containers("demo")[0].oneoff
    assert writable_binds_held("demo") == [
        docker_containers.HeldBind("web", "demo-web-run-1", "/p/tools")]


def test_container_metadata_remains_readable_when_its_image_is_gone(daemon):
    doc = _gone("demo-web-1", "web")
    doc["State"].update(Status="running", StartedAt="2026-10-01T12:00:00Z")
    doc["Config"]["User"] = "1000:1000"
    mount = _bind("/p/data")
    doc["Mounts"] = [mount]
    daemon["containers"] = [doc]
    bind_sources, mounts, users = container_readers
    assert start_states("demo")["demo-web-1"].service == "web"
    assert bind_sources("demo") == [("/p/data", True)]
    assert mounts("demo") == [("demo-web-1", "web", mount)]
    assert users("demo") == {"web": "1000:1000"}
    assert writable_binds_held("demo") == [
        docker_containers.HeldBind("web", "demo-web-1", "/p/data")]
    assert running_without_image("demo") == {"web": ["demo-web-1"]}


@pytest.mark.parametrize("labels", [["unreadable"], "unreadable"])
def test_image_labels_must_be_a_mapping(monkeypatch, labels):
    out = json.dumps([{"Id": _IMG, "Config": {"Labels": labels}}])
    monkeypatch.setattr(docker_containers, "_run", lambda cmd, **k: _completed(0, out))
    with pytest.raises(DockerError, match="Config.Labels is not an object; rebuild the image"):
        local_image("example/web:1")
