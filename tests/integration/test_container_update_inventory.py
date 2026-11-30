# SPDX-License-Identifier: Apache-2.0
"""container-update works on the deployed model and real image identities
(review findings 15 and 08).

Each test deploys a real Compose project from images in a throwaway
registry, approves the digests it runs, then pushes a new digest under the
tag. The gate probes the registry, pulls by digest and recreates (no
cooldown here: tests/integration/test_container_update_cooldown.py covers
it); change detection, recreate, health wait and rollback all run against
Docker.
"""
from __future__ import annotations

import uuid

import pytest
import yaml

from boxmunge.container_update import update_target_locked
from boxmunge.supply_chain.ledger import read_ledger
from tests.integration import nonroot_cases as nc
from tests.integration.conftest import skip_no_docker
from tests.integration import image_identity_cases as ic
from tests.integration.test_container_update_cooldown import box_fixture  # noqa: F401
from tests.integration.test_container_update_cooldown import deploy_approved, push, target

pytestmark = [pytest.mark.integration, skip_no_docker]

_SERVE = {"command": nc.SLEEP}


def _setup(registry, box, tmp_path, services, *, compose_text=None, extra_files=None,
           backup=None, capsys):
    """Deploy `services` (each image a fresh registry repo's :1 at v1);
    returns (paths, project, refs)."""
    paths, projects = box
    project = ic.project_name()
    projects.append(project)
    refs = {}
    for svc, spec in services.items():
        if spec.get("image") == "REF":
            ref = f"{registry}/boxmunge-inv/{svc}{uuid.uuid4().hex[:8]}:1"
            push(tmp_path, ref, "v1", extra=spec.pop("dockerfile", ""))
            spec["image"] = ref
            refs[svc] = ref
    files = nc.bundle(project, services, backup=backup,
                      declare={s: {"user": "1000:1000"} for s in services})
    if compose_text is not None:
        files["compose.yml"] = compose_text(refs)
    files.update(extra_files(refs) if extra_files else {})
    deploy_approved(paths, project, files, refs, capsys)
    return paths, project, refs


def _running(project, service) -> set[str]:
    import subprocess
    out = subprocess.run(["docker", "ps", "-a", "-q", "--filter",
                          f"label=com.docker.compose.project={project}", "--filter",
                          f"label=com.docker.compose.service={service}"],
                         capture_output=True, text=True, check=True).stdout.split()
    return {subprocess.run(["docker", "inspect", "-f", "{{.Image}}", c], capture_output=True,
                           text=True, check=True).stdout.strip() for c in out}


def _approved_id(paths, project, service) -> str:
    return read_ledger(paths, project).services[service].image_id


def test_interpolated_image_is_updated(registry, box, tmp_path, capsys):
    paths, project, refs = _setup(
        registry, box, tmp_path, {"web": {"image": "REF", **_SERVE}},
        compose_text=lambda refs: yaml.safe_dump({"services": {"web": {
            "image": f"${{WEB_IMAGE:-{refs['web']}}}", **_SERVE}}}), capsys=capsys)
    push(tmp_path, refs["web"], "v2")
    result = update_target_locked(paths, target(paths, project, hours=0))
    assert result["status"] == "succeeded", result
    assert _running(project, "web") == {_approved_id(paths, project, "web")}


def test_included_image_service_is_updated(registry, box, tmp_path, capsys):
    def db_file(refs):
        return {"db.yml": yaml.safe_dump({"services": {"db": {"image": refs["db"],
                                                              **_SERVE}}})}
    paths, project, refs = _setup(
        registry, box, tmp_path, {"db": {"image": "REF", **_SERVE}},
        compose_text=lambda refs: "include:\n  - db.yml\n", extra_files=db_file,
        capsys=capsys)
    push(tmp_path, refs["db"], "v2")
    result = update_target_locked(paths, target(paths, project, hours=0))
    assert result["status"] == "succeeded", result
    assert _running(project, "db") == {_approved_id(paths, project, "db")}


def test_scaled_to_zero_and_finished_one_shot_services_do_not_fail_the_update(
        registry, box, tmp_path, capsys):
    """A replicas-0 service has no container by design, and a migration
    that exited 0 with restart "no" is done, not unhealthy."""
    paths, project, refs = _setup(registry, box, tmp_path, {
        "web": {"image": "REF", **_SERVE},
        "spare": {"image": nc.BUSYBOX, "deploy": {"replicas": 0}, **_SERVE},
        "migrate": {"image": "REF", "command": ["true"], "restart": "no"},
    }, capsys=capsys)
    push(tmp_path, refs["web"], "v2")
    result = update_target_locked(
        paths, target(paths, project, hours=0, strategy="rollback_to_previous"))
    assert result["status"] == "succeeded", result
    assert result["rollback_attempted"] is False
    assert result["applied"] == ["web"]   # migrate's tag did not move


def test_long_running_service_updated_to_exit_zero_is_rolled_back(
        registry, box, tmp_path, capsys):
    """Restart "no" is Compose's default, so a service an update breaks into
    exiting 0 (here, a new upstream CMD) must not pass as a finished one-shot."""
    paths, project, refs = _setup(
        registry, box, tmp_path,
        {"web": {"image": "REF", "dockerfile": 'CMD ["sleep", "3600"]\n'}}, capsys=capsys)
    before = _approved_id(paths, project, "web")
    push(tmp_path, refs["web"], "v2", extra='CMD ["true"]\n')
    result = update_target_locked(
        paths, target(paths, project, hours=0, strategy="rollback_to_previous"))
    assert result["status"] == "failed" and result["reason"] == "unhealthy: web", result
    assert result["rollback_succeeded"] is True
    assert _running(project, "web") == {before}


def test_failed_preupdate_backup_changes_nothing(registry, box, tmp_path, capsys):
    """Audit F01: the pre-update backup fails (its dump command exits
    non-zero in the real container). Nothing is approved or recreated, and
    a restart afterwards still runs the approved image: no tag moved."""
    backup = {"type": "custom", "service": "web", "dump_command": "exit 3",
              "restore_command": "cat > /dev/null"}
    paths, project, refs = _setup(registry, box, tmp_path, {"web": {"image": "REF", **_SERVE}},
                                  backup=backup, capsys=capsys)
    paths.backup_key.parent.mkdir(parents=True, exist_ok=True)
    paths.backup_key.write_text("unused\n")
    before = _approved_id(paths, project, "web")
    push(tmp_path, refs["web"], "v2")
    t = target(paths, project, hours=0)
    t.has_backup = True
    result = update_target_locked(paths, t)
    assert result["status"] == "failed" and result["reason"] == "backup_failed", result
    assert _approved_id(paths, project, "web") == before
    nc.compose(paths, project, "up", "-d", "--force-recreate", "--pull", "never")
    assert _running(project, "web") == {before}
