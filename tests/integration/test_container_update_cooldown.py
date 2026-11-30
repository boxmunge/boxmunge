# SPDX-License-Identifier: Apache-2.0
"""container-update's gate against a real daemon and a real registry.

A new digest pushed under a project's tag waits out the first-seen
cooldown, then is pulled by digest and run, with the overlay rendered from
the ledger's approval. A digest that does not come back healthy is rolled
back to the previous approval and never offered again. A registry that
cannot be reached fails the target and changes nothing.
"""
from __future__ import annotations

import subprocess
import time
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import boxmunge.container_update as cu
from boxmunge import container_recreate
from boxmunge.compose import prepare_compose_override
from boxmunge.container_update import update_target_locked
from boxmunge.container_update_targets import UpdateTarget, read_target_state
from boxmunge.paths import BoxPaths
from boxmunge.supply_chain.ledger import Approval, Entry, Ledger, Seen, read_ledger, update_ledger
from boxmunge.supply_chain.refs import parse_image_ref
from boxmunge.supply_chain.registry_probe import probe_digest
from tests.integration import image_identity_cases as ic
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]

FILES = ["compose.yml", "compose.boxmunge.yml"]
_HEALTH = {"test": ["CMD-SHELL", "test ! -e /broken"], "interval": "1s", "timeout": "1s",
           "retries": 2}


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True,
                          timeout=300).stdout.strip()


def push(tmp_path: Path, ref: str, version: str, *, broken: bool = False,
         extra: str = "") -> str:
    """Push an image whose /version says `version` (and /broken exists when
    `broken`; `extra` Dockerfile lines) as `ref`; returns its digest. One
    manifest, no attestations."""
    d = tmp_path / f"img-{uuid.uuid4().hex[:8]}"
    d.mkdir()
    extra += "RUN touch /broken\n" if broken else ""
    (d / "Dockerfile").write_text(f"FROM {nc.BUSYBOX}\nRUN echo {version} > /version\n{extra}")
    _docker("build", "-q", "--provenance=false", "--sbom=false", "-t", ref, str(d))
    _docker("push", "-q", ref)
    _docker("image", "rm", ref)
    return probe_digest(ref)


def _deploy(paths: BoxPaths, project: str, ref: str, capsys) -> str:
    """Deploy `ref` as service app, approve the digest it runs, render the
    overlay and start it; returns that digest."""
    files = nc.bundle(project, {"app": {"image": ref, "command": nc.SLEEP,
                                        "healthcheck": _HEALTH}},
                      declare={"app": {"user": "1000:1000"}})
    return deploy_approved(paths, project, files, {"app": ref}, capsys)["app"]


def deploy_approved(paths: BoxPaths, project: str, files: dict[str, str],
                    refs: dict[str, str], capsys) -> dict[str, str]:
    """Deploy the bundle `files`, approve the digest each of `refs`
    ({service: ref}) runs, as the release paths do, render the overlay and
    start it. Returns {service: approved digest}."""
    rc, out = nc.deploy(paths, project, files, capsys)
    assert rc == 0, out
    then = datetime.now(timezone.utc) - timedelta(days=10)
    entries, digests = {}, {}
    for service, ref in refs.items():
        digest = probe_digest(ref)
        repository = parse_image_ref(ref).repository
        _docker("pull", "-q", f"{repository}@{digest}")
        entries[service] = Entry(
            ref=ref, repository=repository, approved=Approval(digest, "deploy", then),
            image_id=_docker("image", "inspect", "-f", "{{.Id}}", f"{repository}@{digest}"),
            seen=(Seen(digest, then, then),), last_failed=None, verified=None)
        digests[service] = digest
    update_ledger(paths, project, lambda _: Ledger(project, entries, {}))
    manifest = yaml.safe_load((paths.project_dir(project) / "manifest.yml").read_text())
    prepare_compose_override(paths, manifest, component="test")
    nc.compose(paths, project, "up", "-d")
    return digests


def target(paths: BoxPaths, project: str, *, hours: int,
            strategy: str = "leave_broken") -> UpdateTarget:
    return UpdateTarget(name=project, project_dir=paths.project_dir(project),
                        compose_files=FILES, strategy=strategy, has_backup=False,
                        cooldown_hours=hours)


def _version(paths: BoxPaths, project: str) -> str:
    return nc.compose(paths, project, "exec", "-T", "app", "cat", "/version").strip()


@pytest.fixture(name="box")
def box_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(container_recreate, "NO_HEALTHCHECK_GRACE_SEC", 0)
    monkeypatch.setattr(container_recreate, "HEALTHCHECK_POLL_INTERVAL_SEC", 1)
    paths = ic.box_paths(tmp_path / "boxmunge")
    projects: list[str] = []
    yield paths, projects
    for project in projects:
        nc.teardown(paths, project)


def test_new_digest_waits_out_the_cooldown_then_is_pulled_by_digest(
        registry, box, tmp_path, monkeypatch, capsys) -> None:
    paths, projects = box
    project = ic.project_name()
    projects.append(project)
    repository = f"{registry}/boxmunge-cooldown/app{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:1"
    push(tmp_path, ref, "v1")
    d1 = _deploy(paths, project, ref, capsys)
    tag_id = _docker("image", "inspect", "-f", "{{.Id}}", ref)
    d2 = push(tmp_path, ref, "v2")
    _docker("tag", tag_id, ref)   # the push built over the deploy's tag; put it back

    result = update_target_locked(paths, target(paths, project, hours=24))
    assert result["status"] == "no_change", result
    assert _version(paths, project) == "v1"
    assert [s.digest for s in read_ledger(paths, project).services["app"].seen][-1] == d2

    tomorrow = datetime.now(timezone.utc) + timedelta(hours=24)
    monkeypatch.setattr(cu, "_now", lambda: tomorrow)
    result = update_target_locked(paths, target(paths, project, hours=24))
    assert result["status"] == "succeeded", result
    assert _version(paths, project) == "v2"
    approved = read_ledger(paths, project).services["app"].approved
    assert (approved.digest, approved.how) == (d2, "cooldown")
    assert f"{repository}@{d2}" in (paths.project_dir(project) / "compose.boxmunge.yml").read_text()
    # Pulled by digest: the tag still names what the deploy pulled.
    assert _docker("image", "inspect", "-f", "{{.Id}}", ref) == tag_id
    assert read_target_state(paths, project)["previous_digests"] == {"app": d1}


def test_unhealthy_digest_rolls_back_to_the_previous_approval(
        registry, box, tmp_path, capsys) -> None:
    paths, projects = box
    project = ic.project_name()
    projects.append(project)
    repository = f"{registry}/boxmunge-cooldown/bad{uuid.uuid4().hex[:8]}"
    ref = f"{repository}:1"
    push(tmp_path, ref, "v1")
    d1 = _deploy(paths, project, ref, capsys)
    d2 = push(tmp_path, ref, "v2", broken=True)

    rollback = target(paths, project, hours=0, strategy="rollback_to_previous")
    result = update_target_locked(paths, rollback)
    assert result["status"] == "failed" and result["reason"] == "unhealthy: app", result
    assert result["rollback_succeeded"] is True, result
    assert _version(paths, project) == "v1"
    entry = read_ledger(paths, project).services["app"]
    assert (entry.approved.digest, entry.last_failed) == (d1, d2)
    assert update_target_locked(paths, rollback)["status"] == "no_change"


def _registry_that_goes_away() -> tuple[str, str]:
    """(address, container): a second throwaway registry the test stops."""
    name = f"bm-gone-{uuid.uuid4().hex[:8]}"
    port = 20000 + uuid.uuid4().int % 9000
    _docker("run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5000", "registry:2")
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/v2/", timeout=1)
            break
        except OSError:
            time.sleep(0.2)
    else:
        pytest.fail("the test registry did not come up")
    return f"localhost:{port}", name


def test_unreachable_registry_fails_the_target_and_changes_nothing(
        box, tmp_path, capsys) -> None:
    paths, projects = box
    project = ic.project_name()
    projects.append(project)
    host, container = _registry_that_goes_away()
    try:
        ref = f"{host}/boxmunge-cooldown/gone:1"
        push(tmp_path, ref, "v1")
        d1 = _deploy(paths, project, ref, capsys)
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    before = read_ledger(paths, project)

    result = update_target_locked(paths, target(paths, project, hours=0))
    assert result["status"] == "failed", result
    assert result["reason"].startswith("probe_failed: "), result
    assert read_ledger(paths, project) == before
    assert read_target_state(paths, project)["last_status"] == "failed"
    assert read_target_state(paths, project)["current_digests"] == {"app": d1}
    assert _version(paths, project) == "v1"
