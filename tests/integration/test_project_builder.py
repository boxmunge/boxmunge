# SPDX-License-Identifier: Apache-2.0
"""Project builders retain their own cache and load exact local base images."""
import json
import subprocess
import uuid

import pytest

from boxmunge.build_local_images import contexts
from boxmunge.docker_run import run
from boxmunge.project_builder import ensure, remove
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
            container = f'buildx_buildkit_boxmunge-{projects[0]}0'
            stats = json.loads(docker('stats', '--no-stream', '--format', '{{json .}}', container))
            disk = docker('buildx', 'du', '--builder', 'boxmunge-' + projects[0])
            print('BUILDER_IDLE_MEMORY=' + stats['MemUsage'])
            print('BUILDER_DISK=' + disk)
            remove(projects[0])
            assert ensure(projects[0]) == 'boxmunge-' + projects[0]
            captured = capsys.readouterr().out
            assert 'Creating missing project builder' in captured
            print(captured)
    finally:
        for project in projects:
            remove(project)
        if images:
            subprocess.run(['docker', 'image', 'rm', '-f', *images], capture_output=True)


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
        (tmp_path / 'compose.yml').write_text(f'services:\n  web:\n    build: .\n    image: {output}\n')
        (tmp_path / 'Dockerfile').write_text(f'FROM {base}\nRUN echo compose > /proof\n')
        target = ReleaseTarget(project, ComposeTarget(cwd=tmp_path, project_name=project, files=['compose.yml']))
        _compose_build(target, ['web'], pull=False)
        assert docker('run', '--rm', '--network', 'none', output, 'cat', '/proof') == 'compose'
        # Autofix uses the same transport, with a registry digest as its base name.
        digest = json.loads(docker('image', 'inspect', _BASE))[0]['RepoDigests'][0]
        build_image(f'FROM {digest}\nRUN echo patched > /proof\n', patched, project=project, base=digest)
        assert docker('run', '--rm', '--network', 'none', patched, 'cat', '/proof') == 'patched'
    finally:
        remove(project)
        subprocess.run(['docker', 'image', 'rm', '-f', base, output, patched], capture_output=True)
