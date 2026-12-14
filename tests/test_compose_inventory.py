# SPDX-License-Identifier: Apache-2.0
"""One `docker ps` says which containers run each service of every Compose
project; check-all, health and the console ask it once per tick."""
from __future__ import annotations

import json
import subprocess

import pytest

from boxmunge import compose_inventory
from boxmunge.compose_inventory import FORMAT, parse
from boxmunge.docker_run import DockerError

# The real listing; the autouse fake_containers fixture replaces it per test.
REAL_INVENTORY = compose_inventory.running_inventory


def _rows(*rows: tuple[str, str, str, str]) -> str:
    return "".join("\t".join((*r, "abc", "" if r[3].lower() == "true" else "1", "/opt/projects/" + r[1])) + "\n" for r in rows)


def test_running_containers_by_project_and_service_names_sorted() -> None:
    inv = parse(_rows(("app-web-2", "app", "web", "False"), ("app-web-1", "app", "web", "False"),
                      ("custom", "app", "api", "False"), ("other-db-1", "other", "db", "False")))
    assert inv.services("app") == {"api": ["custom"], "web": ["app-web-1", "app-web-2"]}
    assert inv.services("other") == {"db": ["other-db-1"]}
    assert inv.services("absent") == {}
    assert inv.is_running("app") and inv.is_running("app", "api")
    assert not inv.is_running("app", "worker") and not inv.is_running("absent")


def test_run_one_offs_are_not_service_containers() -> None:
    inv = parse(_rows(("app-web-run-1", "app", "web", "True"),
                      ("app-web-1", "app", "web", "False")))
    assert inv.services("app") == {"web": ["app-web-1"]}


def test_a_container_without_a_service_label_blinds_only_its_project() -> None:
    inv = parse(_rows(("stray", "app", "", "False"), ("ok-web-1", "ok", "web", "False")))
    assert inv.services("ok") == {"web": ["ok-web-1"]}
    with pytest.raises(DockerError, match="stray carries the compose project label but no"):
        inv.services("app")


def test_an_unreadable_line_fails_loudly() -> None:
    with pytest.raises(DockerError, match="not 7 tab-separated fields"):
        parse("app-web-1 app web\n")


@pytest.mark.parametrize("project,scope", [
    (None, ["--filter", "label=com.docker.compose.project"]),
    ("app", ["--filter", "label=com.docker.compose.project=app"]),
])
def test_one_docker_ps_of_running_containers(monkeypatch, project, scope) -> None:
    seen = []

    def run(cmd, **kw):
        seen.append((cmd, kw["timeout"]))
        if cmd[:2] == ["docker", "ps"]:
            out = _rows(("id1", "app", "web", "False"))
        elif cmd[:3] == ["docker", "container", "inspect"]:
            labels = dict(zip(compose_inventory._LABELS,
                              ["app", "web", "False", "abc", "1", "/opt/projects/app"],
                              strict=True))
            out = json.dumps([{"Name": "/app-web-1", "Image": "sha256:abc",
                               "Config": {"Labels": labels}}])
        else:
            out = json.dumps([{"Id": "sha256:abc", "Config": {"Labels": {}}}])
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(subprocess, "run", run)
    inv = REAL_INVENTORY(project, timeout=7)
    assert seen == [(["docker", "ps", *scope, "--format", FORMAT], 7),
                    (["docker", "container", "inspect", "id1"], 7),
                    (["docker", "image", "inspect", "sha256:abc"], 7)]
    assert "-a" not in seen[0][0]   # running containers only, as State.Running
    assert inv.services("app") == {"web": ["app-web-1"]}


def test_docker_failing_is_an_error_not_an_empty_box(monkeypatch) -> None:
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 1, "", "Cannot connect to the Docker daemon"))
    with pytest.raises(DockerError, match="Cannot connect"):
        REAL_INVENTORY()


@pytest.mark.parametrize("index,value", [(3, ""), (4, ""), (5, ""), (5, "0"), (5, "-1"),
                                         (6, ""), (6, "relative")])
def test_incomplete_compose_creation_metadata_is_not_service_membership(index, value):
    fields = _rows(("plain", "app", "web", "False")).rstrip("\n").split("\t")
    fields[index] = value
    assert parse("\t".join(fields)).services("app") == {}


def test_project_and_service_labels_alone_do_not_establish_membership():
    assert parse("plain\tapp\tweb\t\t\t\t\n").services("app") == {}
    assert parse("plain\tapp\t\t\t\t\t\n").services("app") == {}


@pytest.mark.parametrize("reserved", [True, False])
def test_running_inventory_checks_image_labels_and_keeps_other_projects_readable(
        monkeypatch, reserved):
    seen = []
    docs = [{"Name": f"/{project}-web-1", "Image": f"sha256:{project}",
             "Config": {"Labels": dict(zip(compose_inventory._LABELS,
                 [project, "web", "False", "abc", "1", f"/opt/projects/{project}"], strict=True))}}
            for project in ("app", "other")]

    def run(cmd, **kw):
        seen.append(cmd)
        if cmd[1] == "ps":
            out = _rows(*[(f"id-{project}", project, "web", "False")
                          for project in ("app", "other")])
        elif cmd[1] == "container":
            out = json.dumps(docs)
        else:
            out = json.dumps([{"Id": "sha256:other", "Config": {"Labels": {}}},
                              {"Id": "sha256:app", "Config": {"Labels":
                                  {"com.docker.compose.config-hash": "abc"} if reserved else {}}}])
        return subprocess.CompletedProcess(cmd, 0, out, "")

    monkeypatch.setattr(subprocess, "run", run)
    inv = REAL_INVENTORY()
    assert inv.services("other") == {"web": ["other-web-1"]}
    if reserved:
        with pytest.raises(DockerError, match="Remove these labels"):
            inv.services("app")
    else:
        assert inv.services("app") == {"web": ["app-web-1"]}
    assert len(seen) == 3


def test_empty_inventory_does_not_inspect(monkeypatch):
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", run)
    assert REAL_INVENTORY().services("app") == {}
    assert len(seen) == 1
