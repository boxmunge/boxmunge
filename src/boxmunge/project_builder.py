# SPDX-License-Identifier: Apache-2.0
"""A separate BuildKit cache and worker for each project's builds."""
import re
from collections.abc import Iterator
from contextlib import contextmanager

from boxmunge.docker_run import DockerError, run
from boxmunge.paths import validate_project_name

BUILDKIT_IMAGE = "moby/buildkit@sha256:cec9f139f45e93c5c69c60f8b07cfad9f43f4ef6b6a6cd917527fea5ff2e3dea"


def builder_name(project: str) -> str:
    validate_project_name(project)
    return f"boxmunge-{project}"


def ensure(project: str) -> str:
    name = builder_name(project)
    state = run(['docker', 'buildx', 'inspect', name],
                capture=True, check=False)
    missing = state.returncode != 0
    if missing and not any(word in (state.stderr or '').lower()
                           for word in ('no builder', 'not found', 'does not exist')):
        raise DockerError(f"Cannot inspect project builder {name}: {state.stderr}. Check docker buildx ls and retry.")
    broken = False
    if not missing:
        drivers = re.findall(r'^Driver:\s+(\S+)', state.stdout, re.M)
        statuses = re.findall(r'^Status:\s+(\S+)', state.stdout, re.M)
        if not drivers or not statuses:
            raise DockerError(f"Project builder {name} returned unreadable metadata. Inspect docker buildx inspect {name} and retry.")
        broken = drivers != ['docker-container'] or len(statuses) != 1 or statuses[0] not in ('running', 'inactive', 'stopped')
    if missing or broken:
        print(f"  {'Recreating broken' if broken else 'Creating missing'} project builder {name}.")
        if broken:
            run(['docker', 'buildx', 'rm', '--force', name], capture=True)
        run(['docker', 'buildx', 'create', '--name', name, '--driver', 'docker-container',
             '--driver-opt', 'default-load=true', '--driver-opt', f'image={BUILDKIT_IMAGE}'], capture=True)
    try:
        run(['docker', 'buildx', 'inspect', '--bootstrap', name], capture=True)
    except DockerError:
        if missing or broken:
            raise
        print(f"  Recreating project builder {name}: its worker could not start.")
        run(['docker', 'buildx', 'rm', '--force', name], capture=True)
        run(['docker', 'buildx', 'create', '--name', name, '--driver', 'docker-container',
             '--driver-opt', 'default-load=true', '--driver-opt', f'image={BUILDKIT_IMAGE}'], capture=True)
        run(['docker', 'buildx', 'inspect', '--bootstrap', name], capture=True)
    return name


@contextmanager
def session(project: str) -> Iterator[str]:
    """Start the project's builder for one build and stop it afterwards.

    A stopped worker holds no memory; its cache volume survives the stop, so
    the next build starts warm a few seconds later. Callers hold the project
    lock for the whole build, so no other build of this project shares the
    worker while it stops. A failed stop leaves a running worker, not a
    broken build, so it is reported rather than raised."""
    name = ensure(project)
    try:
        yield name
    finally:
        stopped = run(['docker', 'buildx', 'stop', name], capture=True, check=False)
        if stopped.returncode:
            print(f"  Warning: project builder {name} is still running and holding memory: "
                  f"{(stopped.stderr or '').strip()}. Run docker buildx stop {name} to free it.")


def remove(project: str) -> None:
    name = builder_name(project)
    result = run(['docker', 'buildx', 'inspect', name], capture=True, check=False)
    if result.returncode:
        if any(word in (result.stderr or '').lower()
               for word in ('no builder', 'not found', 'does not exist')):
            return
        raise DockerError(f"Cannot inspect project builder {name}: {result.stderr}. Check docker buildx ls and retry project-delete.")
    run(['docker', 'buildx', 'rm', '--force', name], capture=True)
