# SPDX-License-Identifier: Apache-2.0
"""Project builders retain their own cache and load exact local base images."""
import json
import subprocess
import uuid

import pytest

from boxmunge.build_local_images import contexts
from boxmunge.docker_run import run
from boxmunge.project_builder import ensure, remove, session, worker_name
from tests.integration.conftest import skip_no_docker

pytestmark = [pytest.mark.integration, skip_no_docker]
_BASE = 'alpine:3.20'


def docker(*args):
    return subprocess.run(['docker', *args], capture_output=True, text=True, check=True).stdout.strip()


def test_project_builders_have_separate_persistent_caches_and_local_images(tmp_path, capsys):
    projects = ['bmbuild' + uuid.uuid4().hex[:10] for _ in range(2)]
    images = []
    try:
        with contexts({'base': _BASE}) as (_, exported):
            for i, project in enumerate(projects):
                builder = ensure(project)
                for attempt in range(2):
                    tag = f'boxmunge.invalid/{project}/web:test{attempt}'
                    images.append(tag)
                    content = ('FROM base\nRUN --mount=type=cache,id=packages,target=/cache '
                               'if [ -e /cache/owner ]; then cat /cache/owner > /seen; '
                               f'else echo {project} > /cache/owner; echo empty > /seen; fi; echo {attempt} > /attempt\n')
                    run(['docker', 'buildx', 'build', '--load', '--build-context',
                         'base=' + exported['base'], '-t', tag, '-'],
                        capture=True, input=content, timeout=120, builder=builder)
                    assert docker('run', '--rm', '--network', 'none', tag, 'cat', '/seen') == (
                        'empty' if attempt == 0 else project)
            container = worker_name(projects[0])
            stats = json.loads(docker('stats', '--no-stream', '--format', '{{json .}}', container))
            disk = docker('buildx', 'du', '--builder', 'boxmunge-' + projects[0])
            print('BUILDER_IDLE_MEMORY=' + stats['MemUsage'])
            print('BUILDER_DISK=' + disk)
            remove(projects[0])
            assert ensure(projects[0]) == 'boxmunge-' + projects[0]
            captured = capsys.readouterr().out
            assert 'Creating missing build worker' in captured
            print(captured)
    finally:
        for project in projects:
            remove(project)
        if images:
            subprocess.run(['docker', 'image', 'rm', '-f', *images], capture_output=True)


def test_a_worker_runs_as_the_build_account_on_the_host():
    """Not remapped (the integration job's daemon): the worker's processes are
    the boxmunge-build account's on the host, never uid 1000, and its cache
    volume is made for those ids, its root theirs."""
    from boxmunge.build_account import worker_ids
    from boxmunge.build_cache import CACHE_LABEL, cache_name
    uid, gid, steps = worker_ids()
    project = 'bmbuild' + uuid.uuid4().hex[:10]
    try:
        with session(project) as builder, contexts({'base': _BASE}) as (_, exported):
            # A step's root is the account; its other ids the account's reserved block.
            tag = f'boxmunge.invalid/{project}/web:ids'
            run(['docker', 'buildx', 'build', '--load', '--build-context', 'base=' + exported['base'],
                 '-t', tag, '-'], capture=True, timeout=120, builder=builder,
                input='FROM base\nRUN cat /proc/self/uid_map > /uid_map\n')
            uid_map = [line.split() for line in docker('run', '--rm', '--network', 'none', tag,
                                                        'cat', '/uid_map').splitlines()]
            docker('image', 'rm', '-f', tag)
            assert uid_map == [['0', str(uid), '1'], ['1', str(steps), '65536']]
            doc = json.loads(docker('container', 'inspect', worker_name(project)))[0]
            assert doc['Config']['User'] == f'{uid}:{gid}'
            with open(f"/proc/{doc['State']['Pid']}/status", encoding='ascii') as f:
                status = dict(line.split(':', 1) for line in f if line.startswith(('Uid', 'Gid')))
            assert set(status['Uid'].split()) == {str(uid)} and set(status['Gid'].split()) == {str(gid)}
        volume = json.loads(docker('volume', 'inspect', cache_name(project)))[0]
        assert volume['Labels'][CACHE_LABEL] == f'{uid}:{gid}:host-{steps}'
        assert docker('run', '--rm', '--network', 'none', '-v', f'{cache_name(project)}:/c:ro',
                      _BASE, 'stat', '-c', '%u:%g', '/c') == f'{uid}:{gid}'
    finally:
        remove(project)


def test_compose_and_autofix_build_from_exact_local_images(tmp_path):
    from boxmunge.commands.deploy_build import _compose_build
    from boxmunge.docker import build_image
    from boxmunge.release_target import ReleaseTarget
    from boxmunge.staged_release import ComposeTarget
    project = 'bmbuild' + uuid.uuid4().hex[:10]
    base = f'boxmunge.invalid/{project}/base:latest'
    output = f'boxmunge.invalid/{project}/web:latest'
    patched = f'boxmunge.invalid/{project}/patched:latest'
    docker('tag', _BASE, base)
    try:
        # The Dockerfile sits outside the build context but inside the project:
        # bake must read it and the handed-over base, and nothing else outside.
        (tmp_path / 'app').mkdir()
        (tmp_path / 'compose.yml').write_text(
            f'services:\n  web:\n    build:\n      context: ./app\n      dockerfile: ../Dockerfile\n'
            f'    image: {output}\n')
        (tmp_path / 'Dockerfile').write_text(f'FROM {base}\nRUN echo compose > /proof\n')
        target = ReleaseTarget(project, ComposeTarget(cwd=tmp_path, project_name=project, files=['compose.yml']))
        _compose_build(None, target, ['web'], pull=False)
        assert docker('run', '--rm', '--network', 'none', output, 'cat', '/proof') == 'compose'
        # Autofix uses the same transport, with a registry digest as its base name.
        digest = json.loads(docker('image', 'inspect', _BASE))[0]['RepoDigests'][0]
        build_image(f'FROM {digest}\nRUN echo patched > /proof\n', patched, project=project, base=digest)
        assert docker('run', '--rm', '--network', 'none', patched, 'cat', '/proof') == 'patched'
    finally:
        remove(project)
        subprocess.run(['docker', 'image', 'rm', '-f', base, output, patched], capture_output=True)


def test_build_steps_run_unprivileged_in_a_rootless_worker():
    """The worker is an ordinary container in the daemon's user namespace,
    and a build step's root is the worker's unprivileged user, not uid 0."""
    project = 'bmbuild' + uuid.uuid4().hex[:10]
    tag = f'boxmunge.invalid/{project}/web:rootless'
    try:
        with contexts({'base': _BASE}) as (_, exported), session(project) as builder:
            host = json.loads(docker('container', 'inspect', worker_name(project)))[0]['HostConfig']
            assert host['Privileged'] is False and host['UsernsMode'] == ''
            assert host['RestartPolicy']['Name'] == 'no'
            run(['docker', 'buildx', 'build', '--load', '--build-context', 'base=' + exported['base'],
                 '-t', tag, '-'], capture=True, timeout=120, builder=builder,
                input='FROM base\nRUN head -n1 /proc/self/uid_map > /map\n')
        inside, outside, _ = docker('run', '--rm', '--network', 'none', tag, 'cat', '/map').split()
        assert inside == '0' and outside != '0'
        assert docker('container', 'inspect', '--format', '{{.State.Running}}', worker_name(project)) == 'false'
    finally:
        remove(project)
        subprocess.run(['docker', 'image', 'rm', '-f', tag], capture_output=True)
    assert subprocess.run(['docker', 'volume', 'inspect', worker_name(project)], capture_output=True).returncode
