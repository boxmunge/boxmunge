# SPDX-License-Identifier: Apache-2.0
"""Warn when a production admin container stops or restarts after start."""
import sys
import time

from boxmunge.compose_inventory import running_inventory
from boxmunge.docker_run import DockerError, run as docker_run
from boxmunge.safe_text import line

WINDOW = 20.0
POLL = 1.0
FORMAT = '{{.Id}} {{.State.Status}} {{.State.Restarting}} {{.RestartCount}}'


def _snapshot(project, service, timeout):
    containers = running_inventory(project, timeout=timeout).services(project).get(service, [])
    if not containers:
        raise ValueError('no running container')
    result = docker_run(['docker', 'inspect', '--format', FORMAT, *containers],
                        capture=True, timeout=timeout)
    states = []
    for row in result.stdout.splitlines():
        try:
            identity, status, restarting, count = row.split()
            restarts = int(count)
            if restarting not in ('true', 'false') or restarts < 0:
                raise ValueError
        except ValueError:
            raise ValueError(f'Docker returned an unexpected container state: {row!r}') from None
        if status != 'running' or restarting == 'true':
            raise ValueError(f'container {identity} is {status} after {restarts} restart(s)')
        states.append((identity, restarts))
    if len(states) != len(containers):
        raise ValueError('Docker did not return every admin container state')
    return sorted(states)


def wait_running(project, service, *, timeout=WINDOW, clock=time.monotonic, sleep=time.sleep):
    """Observe running containers and unchanged restart counts for about 20 s.

    Historical restarts are allowed. Replacements, stops and new restarts
    fail the observation. Each Docker call has at most a two-second timeout.
    """
    deadline = clock() + timeout
    initial = None
    while True:
        state = _snapshot(project, service, max(1, min(2, deadline - clock())))
        if initial is None:
            initial = state
        elif state != initial:
            raise ValueError('admin containers changed or their restart count increased')
        remaining = deadline - clock()
        if remaining <= 0:
            return
        sleep(min(POLL, remaining))


def warn_unstable_admin(project, manifest, *, wait=None):
    definition = manifest.get('admin')
    if not definition:
        return
    service = definition['service']
    try:
        (wait or wait_running)(project, service)
    except (DockerError, OSError, ValueError) as exc:
        print(f'WARNING: admin service {service} did not stay up; '
              f'see boxmunge logs {project} {service}. {line(str(exc), 500)}', file=sys.stderr)
