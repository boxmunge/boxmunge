# SPDX-License-Identifier: Apache-2.0
"""Guarded stops with a service removed from the current Compose files."""
from __future__ import annotations

import uuid

import pytest
import yaml

from boxmunge import compose_stop, docker_containers
from tests.integration.conftest import skip_no_docker
from tests.integration.docker_images import BUSYBOX, docker

pytestmark = [pytest.mark.integration, skip_no_docker]


@pytest.mark.parametrize("operation,remove_orphans", [("stop", False), ("down", False),
                                                     ("down", True)])
def test_removed_service_is_stopped_without_invalidating_compose(
        tmp_path, operation, remove_orphans):
    project = f"bmstop{uuid.uuid4().hex[:10]}"
    compose = tmp_path / "compose.yml"
    service = {"image": BUSYBOX, "command": ["sleep", "300"], "network_mode": "none"}
    compose.write_text(yaml.safe_dump({"services": {"web": service, "old": service}}))
    try:
        docker("compose", "-p", project, "up", "-d", "--pull", "never", cwd=tmp_path)
        before = docker_containers.project_containers(project)
        assert {c.service for c in before if c.running} == {"web", "old"}
        compose.write_text(yaml.safe_dump({"services": {"web": service}}))
        kwargs = {"remove_orphans": remove_orphans} if operation == "down" else {}
        getattr(compose_stop, f"compose_{operation}")(tmp_path, project_name=project, **kwargs)
        after = docker_containers.project_containers(project)
        assert not any(c.running for c in after)
        assert {c.service for c in after} == (
            {"web", "old"} if operation == "stop" else set() if remove_orphans else {"old"})
    finally:
        ids = docker("ps", "-aq", "--filter", f"label=com.docker.compose.project={project}").split()
        if ids:
            docker("rm", "-f", "--", *ids)
