# SPDX-License-Identifier: Apache-2.0
"""A deployed build service's image, across the starts after its deploy,
against a real daemon (plain here, and on both image stores in the dind job).

A start runs the image its deploy built; it never builds. Before 0.11.3 an
upgrade restart ran `compose up --build`. On the containerd image store
that moved the image's name to a new index (a fresh provenance
attestation, even from cache) while Compose, which compares the platform
manifest, left the container on the old index, which the store then
dropped: `docker image inspect` of the container's image failed, and with
it every listing of the project's containers (check's smoke, the CVE scan,
container-update, resume).
"""
from __future__ import annotations

import json
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from boxmunge.commands.upgrade_steps import restart_projects
from boxmunge.compose import prepare_compose_override
from boxmunge.compose_guard import ComposeRefused, compose_up_checked
from boxmunge.docker import compose_up
from boxmunge.docker_containers import fleet_containers, local_image, project_containers
from boxmunge.docker_run import DockerError
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.drift import find_digest_drift, fleet_lookup
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger
from tests.deploy_helpers import mark_deployed
from tests.integration import nonroot_cases as nc


def box_paths(root: Path) -> BoxPaths:
    """A boxmunge root of its own: restart_projects restarts every project in it."""
    for sub in ("config", "projects", "state/deploy", "state/health", "logs",
                "caddy/sites", "system", "upgrade-state"):
        (root / sub).mkdir(parents=True)
    (root / "config" / "boxmunge.yml").write_text(
        "hostname: images.localhost\nadmin_email: ops@example.com\n")
    return BoxPaths(root=root)


def project_name() -> str:
    return f"bmimg{uuid.uuid4().hex[:8]}"


def _bundle(project: str, marker: str) -> dict[str, str]:
    return nc.bundle(project, {"web": {"build": ".", "command": nc.SLEEP}},
                     files={"Dockerfile": f"FROM {nc.BUSYBOX}\nCOPY marker /marker\n",
                            "marker": marker})


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True,
                          timeout=300).stdout.strip()


def _web(project: str) -> dict:
    (doc,) = json.loads(_docker("container", "inspect", f"{project}-web-1"))
    return doc


def _image_present(image_id: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image_id],
                          capture_output=True).returncode == 0


def containerd_store() -> bool:
    return "io.containerd.snapshotter" in _docker("info", "--format", "{{json .DriverStatus}}")


def _restart(paths: BoxPaths, project: str) -> None:
    result = restart_projects(paths, refused=())
    assert result.succeeded == [project], result


def case_restart_starts_the_deployed_image(paths: BoxPaths, project: str, capsys) -> None:
    """The build context changed on disk after the deploy: the restart still
    runs the deployed image, and its container's image stays inspectable."""
    rc, out = nc.deploy(paths, project, _bundle(project, "deployed\n"), capsys)
    assert rc == 0, out
    before = _web(project)
    (paths.project_dir(project) / "marker").write_text("edited after the deploy\n")
    _restart(paths, project)
    after = _web(project)
    assert after["Id"] == before["Id"] and after["Image"] == before["Image"]
    assert _image_present(after["Image"])
    assert nc.compose(paths, project, "exec", "-T", "web", "cat", "/marker") == "deployed\n"
    assert [c.name for c in project_containers(project)] == [f"{project}-web-1"]


def case_a_start_recreates_a_container_whose_image_is_gone(
        paths: BoxPaths, project: str, capsys) -> None:
    """A cached rebuild of the deployed name, by hand: on the containerd
    store it takes the running container's image away; the listing says so
    and the next start recreates the container from the deployed image. On
    the graph driver the image cannot go while a container uses it.

    Whether Compose's own up already recreates it differs between Compose
    versions (the dind job's 5.6 leaves it, as the affected box's 5.7 did,
    to the start's own recreate); the container must come back either way."""
    rc, out = nc.deploy(paths, project, _bundle(project, "deployed\n"), capsys)
    assert rc == 0, out
    before = _web(project)
    nc.compose(paths, project, "build", "web")
    if not containerd_store():
        assert _image_present(before["Image"])
        assert [c.image_id for c in project_containers(project)] == [before["Image"]]
        return
    assert not _image_present(before["Image"])
    with pytest.raises(DockerError) as gone:
        project_containers(project)
    assert f"{project}-web-1" in str(gone.value) and "no longer has" in str(gone.value)
    _restart(paths, project)
    after = _web(project)
    assert after["Id"] != before["Id"] and _image_present(after["Image"])
    assert nc.compose(paths, project, "exec", "-T", "web", "cat", "/marker") == "deployed\n"
    assert [c.image_id for c in project_containers(project)] == [after["Image"]]


def case_a_start_whose_image_is_missing_is_refused(
        paths: BoxPaths, project: str, capsys) -> None:
    """With its containers and image gone, a restart builds nothing from
    the files on disk: it is refused, naming the image."""
    rc, out = nc.deploy(paths, project, _bundle(project, "deployed\n"), capsys)
    assert rc == 0, out
    nc.compose(paths, project, "down", "-t", "0")
    _docker("image", "rm", f"boxmunge.invalid/{project}/web")
    result = restart_projects(paths, refused=())
    assert result.start_refused == [project], result
    assert f"the image for web (boxmunge.invalid/{project}/web) is missing" in \
        paths.log_file.read_text()
    assert subprocess.run(["docker", "image", "inspect", f"boxmunge.invalid/{project}/web"],
                          capture_output=True).returncode != 0


def case_a_start_missing_an_image_touches_nothing(
        paths: BoxPaths, project: str, capsys) -> None:
    """web needs db and its image is gone. Compose would recreate db and then
    fail at web; the start is refused before Compose runs, so db keeps its
    container and no stray one is left."""
    files = nc.bundle(project, {
        "db": {"image": nc.BUSYBOX, "command": nc.SLEEP},
        "web": {"build": ".", "command": nc.SLEEP, "depends_on": ["db"]}},
        declare={"db": nc.IMAGE},
        files={"Dockerfile": f"FROM {nc.BUSYBOX}\nCOPY marker /marker\n",
               "marker": "deployed\n"})
    rc, out = nc.deploy(paths, project, files, capsys)
    assert rc == 0, out
    db = _docker("inspect", "--format", "{{.Id}}", f"{project}-db-1")
    nc.compose(paths, project, "rm", "-f", "-s", "web")
    _docker("image", "rm", f"boxmunge.invalid/{project}/web")
    with pytest.raises(ComposeRefused, match=r"the image for web .* is missing.*Nothing was "
                                             r"started or recreated"):
        compose_up_checked(paths, project, component="restore", force_recreate=True,
                           compose_files=["compose.yml", "compose.boxmunge.yml"])
    assert _docker("inspect", "--format", "{{.Id}} {{.State.Running}}",
                   f"{project}-db-1") == f"{db} true"
    listed = _docker("ps", "-a", "--format", "{{.Names}}",
                     "--filter", f"label=com.docker.compose.project={project}")
    assert listed.split() == [f"{project}-db-1"]


def case_a_pinned_up_applies_no_pull_policy(paths: BoxPaths, project: str, capsys) -> None:
    """`--pull never --no-build` wins over a service's pull_policy: neither a
    build nor a pull happens, whatever the file says."""
    project_dir = paths.project_dir(project)
    project_dir.mkdir(parents=True)
    (project_dir / "Dockerfile").write_text(f"FROM {nc.BUSYBOX}\nCOPY marker /marker\n")
    (project_dir / "marker").write_text("built\n")
    local = f"boxmunge.invalid/{project}/cache:1"
    if subprocess.run(["docker", "image", "inspect", nc.BUSYBOX],
                      capture_output=True).returncode != 0:
        _docker("pull", "-q", nc.BUSYBOX)
    _docker("tag", nc.BUSYBOX, local)
    (project_dir / "compose.yml").write_text(json.dumps({"services": {
        "web": {"build": ".", "image": f"{project}-web", "pull_policy": "build",
                "command": nc.SLEEP},
        "cache": {"image": local, "pull_policy": "always", "command": nc.SLEEP}}}))
    # Unpinned, `always` pulls the cache image, from a registry that does not exist.
    with pytest.raises(DockerError, match="cache"):
        compose_up(project_dir, compose_files=["compose.yml"], build=True,
                   project_name=project)
    compose_up(project_dir, compose_files=["compose.yml"], build=True, project_name=project,
               services=["web"])
    built = _docker("image", "inspect", "--format", "{{.Id}}", f"{project}-web")
    (project_dir / "marker").write_text("edited\n")
    compose_up(project_dir, compose_files=["compose.yml"], build=False, pinned=True,
               project_name=project)
    assert _docker("image", "inspect", "--format", "{{.Id}}", f"{project}-web") == built
    assert _docker("exec", f"{project}-web-1", "cat", "/marker") == "built"


def _old_naming(paths: BoxPaths, project: str) -> dict:
    """A project as boxmunge 0.10 left it: Compose named its build by the
    service's own `image:`, and its container was created from that name."""
    project_dir = paths.project_dir(project)
    project_dir.mkdir(parents=True)
    files = nc.bundle(project, {"web": {"build": ".", "image": f"{project}-custom",
                                        "command": nc.SLEEP}},
                      files={"Dockerfile": f"FROM {nc.BUSYBOX}\nCOPY marker /marker\n",
                             "marker": "deployed\n"})
    for name, text in files.items():
        (project_dir / name).write_text(text)
    compose_up(project_dir, project_name=project)
    return yaml.safe_load(files["manifest.yml"])


def case_regenerating_names_a_stopped_containers_build(
        paths: BoxPaths, project: str, capsys) -> None:
    """The overlay's regeneration (an upgrade from 0.10) takes the old name
    off: the stopped container's image gets its platform name first. Before,
    the graph driver deleted it and the containerd store left it nameless."""
    manifest = _old_naming(paths, project)
    _docker("stop", "-t", "0", f"{project}-web-1")
    image_id = _web(project)["Image"]
    prepare_compose_override(paths, manifest, component="upgrade")
    assert local_image(f"{project}-custom") is None
    built = local_image(f"boxmunge.invalid/{project}/web")
    assert built is not None and built.image_id == image_id


def case_a_pinned_start_names_a_nameless_build_and_runs_it(
        paths: BoxPaths, project: str, capsys) -> None:
    """The container's image lost every name (as an upgrade from 0.10 left
    some): the next start, which neither pulls nor builds (`--pull never
    --no-build`, as a quarantine's lift always did), names it and runs it.
    Without the name it would have had nothing to start; a start that
    could build would have built the edited files on disk."""
    manifest = _old_naming(paths, project)
    image_id = _web(project)["Image"]
    prepare_compose_override(paths, manifest, component="upgrade")
    _docker("image", "rm", "-f", f"boxmunge.invalid/{project}/web")
    assert local_image(image_id) is not None
    (paths.project_dir(project) / "marker").write_text("edited after the deploy\n")
    mark_deployed(paths, project)
    compose_up_checked(paths, project, component="resume",
                       compose_files=["compose.yml", "compose.boxmunge.yml"])
    assert local_image(f"boxmunge.invalid/{project}/web").image_id == image_id
    assert _web(project)["Image"] == image_id
    assert nc.compose(paths, project, "exec", "-T", "web", "cat", "/marker") == "deployed\n"


def case_a_start_runs_the_pinned_image(paths: BoxPaths, project: str, capsys) -> None:
    """A patched image pinned under the project's own name (image_pins):
    the next start runs it, container update leaves it alone, and a tag
    moved to another image is refused before Compose runs."""
    from boxmunge.container_update import image_services
    from boxmunge.container_update_targets import UpdateTarget
    from boxmunge.image_pins import ImagePin, pin_ref, write_pins
    rc, out = nc.deploy(paths, project, _bundle(project, "deployed\n"), capsys)
    assert rc == 0, out
    deployed = _web(project)["Image"]
    context = paths.root / "patch"
    context.mkdir()
    (context / "Dockerfile").write_text(
        f"FROM boxmunge.invalid/{project}/web\nRUN echo patched > /marker\n")
    _docker("build", "-q", "-t", f"{project}-patch", str(context))
    patched = _docker("image", "inspect", "--format", "{{.Id}}", f"{project}-patch")
    ref = pin_ref(project, "web", patched)
    _docker("tag", f"{project}-patch", ref)
    _docker("image", "rm", f"{project}-patch")
    write_pins(paths, project, (ImagePin("web", ref, patched, "autofix"),))
    files = ["compose.yml", "compose.boxmunge.yml"]
    compose_up_checked(paths, project, component="resume", compose_files=files)
    assert _web(project)["Image"] == patched != deployed
    assert nc.compose(paths, project, "exec", "-T", "web", "cat", "/marker") == "patched\n"
    target = UpdateTarget(name=project, project_dir=paths.project_dir(project),
                          compose_files=files, strategy="leave_broken", has_backup=False,
                          cooldown_hours=24)
    assert image_services(target) == {}
    _docker("tag", f"boxmunge.invalid/{project}/web", ref)
    with pytest.raises(ComposeRefused, match="is not the one autofix built"):
        compose_up_checked(paths, project, component="resume", compose_files=files)
    assert _web(project)["Image"] == patched


# busybox:1.36 at its index digest (a multi-platform image), as the dind job pins it.
BUSYBOX_PINNED = "busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
BUSYBOX_INDEX = BUSYBOX_PINNED.split("@", 1)[1]


def case_a_container_on_its_approved_index_digest_is_no_drift(
        paths: BoxPaths, project: str, capsys) -> None:
    """A service approved at an index digest, run as `<repository>@<digest>`,
    is not digest drift on either image store: the classic store's image ID
    is the platform's config digest and the containerd store's the index,
    and the container's image is the one `<repository>@<digest>` names on
    both. A service on another image approved at the same digest drifts."""
    repo = "docker.io/library/busybox"
    ref = f"{repo}@{BUSYBOX_INDEX}"
    _docker("pull", "-q", ref)
    side = f"{project}-side"
    build = paths.project_dir(project) / "side"
    build.mkdir(parents=True)
    (build / "Dockerfile").write_text(f"FROM {ref}\nRUN echo side > /side\n")
    _docker("build", "-q", "-t", side, str(build))
    (paths.project_dir(project) / "compose.yml").write_text(yaml.safe_dump({"services": {
        "web": {"image": ref, "command": nc.SLEEP},
        "side": {"image": side, "command": nc.SLEEP}}}))
    subprocess.run(["docker", "compose", "-p", project, "up", "-d"], check=True,
                   cwd=paths.project_dir(project), capture_output=True, timeout=300)
    now = datetime.now(timezone.utc)
    entry = Entry(ref="busybox:1.36", repository=repo,
                  approved=Approval(BUSYBOX_INDEX, "deploy", now), image_id=None, seen=(),
                  last_failed=None, verified=None)
    ledger = Ledger(project, {"web": entry, "side": entry}, {})
    found = find_digest_drift(ledger, project_containers(project), pins=())
    assert [(d.service, d.approved_digest) for d in found] == [("side", BUSYBOX_INDEX)]
    # The views' one fleet read judges it the same: the container's own image
    # ID or repo digests name the approved digest on this store too.
    fleet = fleet_containers()
    containers = fleet.of(project)
    found = find_digest_drift(ledger, containers, pins=(), local=fleet_lookup(containers))
    assert [(d.service, d.approved_digest) for d in found] == [("side", BUSYBOX_INDEX)]


def teardown(paths: BoxPaths, project: str) -> None:
    nc.teardown(paths, project)
    if (paths.project_dir(project) / "compose.yml").exists():
        subprocess.run(["docker", "compose", "-p", project, "down", "-t", "0"],
                       cwd=paths.project_dir(project), capture_output=True)
    subprocess.run(["docker", "image", "rm", f"{project}-web", f"{project}-custom",
                    f"{project}-side",
                    f"boxmunge.invalid/{project}/cache:1"], capture_output=True)
