# SPDX-License-Identifier: Apache-2.0
"""Retire UI containers before a platform rollback to a pre-UI release.

The upgrade shim calls this with the departing release's Python, under its
upgrade and jobs locks, before swapping slots. Unlike explicit UI teardown,
this preserves registrations, keys, sites and plugin data for inspection.
"""
import os

from boxmunge.docker import compose_project_filter
from boxmunge.plugin_artifact import docker
from boxmunge.plugin_host import remove_ingress
from boxmunge.plugin_store import installed


def retire(paths):
    if os.geteuid() != 0:
        raise PermissionError("UI rollback needs the supervisor account.")
    # Repair both the model and saved container endpoints before anything can
    # remove UI networks. This works even when Caddy caused the rollback.
    remove_ingress(paths)
    for name in installed(paths):
        # Match the generated container and its Compose identity, never an
        # operator's unrelated container or a deploy-writable Compose file.
        containers = docker("ps", "-aq", "--filter", f"name=^/boxmunge-plugin-{name}$",
                            *compose_project_filter(name),
                            "--filter", "label=com.docker.compose.service=ui").decode().split()
        for container in containers:
            docker("rm", "--force", container)
