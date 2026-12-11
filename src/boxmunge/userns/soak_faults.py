# SPDX-License-Identifier: Apache-2.0
"""Running services required throughout the reversible userns soak."""
from __future__ import annotations

import json
import subprocess
from collections import Counter

from boxmunge import compose_inventory
from boxmunge.compose_resolve import ComposeResolveError, resolve_deployed_config
from boxmunge.docker_run import DockerError, run as _run
from boxmunge.pause import is_paused
from boxmunge.paths import BoxPaths
from boxmunge.userns.inventory import Inventory
from boxmunge.userns.journal import Journal


def _still_defined(paths: BoxPaths, expected: Counter[tuple[str, str]]) -> Counter[tuple[str, str]]:
    """Redeploys may remove services; only the current model defines them."""
    defined = {}
    for project in sorted({project for project, _ in expected}):
        project_dir = paths.project_dir(project)
        try:
            project_dir.stat()
        except FileNotFoundError:
            continue  # The owner removed the project altogether.
        files = ["compose.yml"]
        if paths.project_compose_override(project).exists():
            files.append("compose.boxmunge.yml")
        model = resolve_deployed_config(project_dir, files, project, all_profiles=True)
        services = model.get("services", {})
        if not isinstance(services, dict) or not all(
                isinstance(svc, dict) for svc in services.values()):
            raise ValueError(f"{project}: deployed services are not a mapping of service mappings")
        defined[project] = services
    return Counter({key: count for key, count in expected.items()
                    if key[1] in defined.get(key[0], {})})


def _service_faults(expected: Counter[tuple[str, str]]) -> list[str]:
    current = compose_inventory.running_inventory()
    services = {key: current.services(key[0]).get(key[1], []) for key in expected}
    names = sorted({name for containers in services.values() for name in containers})
    states = {}
    if names:
        docs = json.loads(_run(["docker", "container", "inspect", *names], capture=True).stdout)
        if not isinstance(docs, list):
            raise ValueError("container inspect did not return a list")
        for doc in docs:
            name = doc["Name"].lstrip("/")
            state = doc["State"]
            if (not isinstance(state, dict) or type(state.get("Running")) is not bool
                    or type(state.get("Restarting")) is not bool
                    or type(state.get("Paused")) is not bool or name in states):
                raise ValueError("container inspect returned an invalid or duplicate state")
            states[name] = state
        if set(states) != set(names):
            raise ValueError("container inspect did not return every requested container")
    bad = []
    for (project, service), count in sorted(expected.items()):
        running = 0
        for name in services[project, service]:
            state = states[name]
            health = (state.get("Health") or {}).get("Status")
            fault = ("restarting" if state["Restarting"] else "paused" if state["Paused"]
                     else f"health {health}" if health not in (None, "healthy") else None)
            if fault:
                bad.append(f"{project}/{service} {fault} ({name}; was running at migration)")
            if state["Running"]:
                running += 1
        if running < count:
            reason = f"{project}/{service} not running (was running at migration)"
            if running:
                reason += f"; {running} of {count} containers running"
            bad.append(reason)
    return bad


def running_faults(paths: BoxPaths, journal: Journal) -> list[str]:
    """Use the pre-switch inventory as the baseline, excluding removed services.

    Missing or unreadable evidence is a bad tick too: an irreversible
    commit must not infer that an unknown service was already stopped.
    Compare Compose services, since migration and deploy replace containers.
    """
    bad = []
    try:
        inv = Inventory.from_json(journal.inventory)
        expected = Counter((c.compose_project, c.service) for c in inv.containers
                           if c.running and c.compose_project in inv.projects and c.service
                           and not is_paused(c.compose_project, paths))
        expected = _still_defined(paths, expected)
        if expected:
            bad.extend(_service_faults(expected))
    except (ComposeResolveError, DockerError, OSError, ValueError, TypeError, KeyError) as exc:
        bad.append(f"cannot verify migration-time running services: {exc}")
    try:
        result = subprocess.run(["systemctl", "is-enabled", "crowdsec.service"],
                                capture_output=True, text=True, check=False, timeout=10)
        lines = result.stdout.splitlines()
        state = lines[0].strip() if lines else ""
        # Only explicit owner choices may waive CrowdSec. Other unit states
        # and inconsistent query results must hold the irreversible commit.
        expected_exit = {"enabled": 0, "enabled-runtime": 0, "disabled": 1, "masked": 1}
        if result.stderr.strip() or result.returncode != expected_exit.get(state):
            bad.append("cannot determine whether crowdsec.service is enabled: "
                       f"systemctl is-enabled returned state {state!r} "
                       f"(exit {result.returncode}): {result.stderr.strip()}")
        elif state in ("enabled", "enabled-runtime"):
            result = subprocess.run(["systemctl", "is-active", "--quiet", "crowdsec.service"],
                                    capture_output=True, text=True, check=False, timeout=10)
            if result.stderr.strip() or result.returncode not in (0, 3):
                bad.append("cannot verify crowdsec.service state: "
                           f"systemctl is-active exited {result.returncode}: {result.stderr.strip()}")
            elif result.returncode != 0:
                bad.append("crowdsec.service not running")
    except (OSError, subprocess.SubprocessError) as exc:
        bad.append(f"cannot verify crowdsec.service state: {exc}")
    return bad
