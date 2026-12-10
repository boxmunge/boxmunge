# SPDX-License-Identifier: Apache-2.0
"""The release publishes one signed, public dashboard starter per release, and
a re-run resumes a draft without replacing or re-signing anything.

The workflow steps' actual shell runs here with local stand-ins for docker,
cosign and gh: no Docker, registry or network.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((REPO / '.github/workflows/release.yml').read_text())
STEPS = WORKFLOW['jobs']['publish']['steps']
SHA = 'f' * 40
DIGEST = 'sha256:' + 'a' * 64
EXISTING_DIGEST = 'sha256:' + 'b' * 64
IMAGE = 'ghcr.io/boxmunge/dashboard-starter'


def _step(name):
    return next(s for s in STEPS if s.get('name') == name)


STAGE = _step('Publish signed dashboard starter')
ANONYMOUS = _step('Check the dashboard starter pulls anonymously')
GATE = _step('A published release is never re-run')
SINGLE = _step('Exactly one release has this tag')

_STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
tool = pathlib.Path(sys.argv[0]).name
env = os.environ
config = env.get('DOCKER_CONFIG', '')
with open(env['CALLS'], 'a') as f:
    f.write(json.dumps([tool, *args, {'DOCKER_CONFIG': config,
        'config_files': sorted(os.listdir(config)) if config and os.path.isdir(config) else None,
        'REGISTRY_TOKEN': env.get('REGISTRY_TOKEN')}]) + '\\n')
def signed(digest):
    print(json.dumps([{'critical': {'identity': {'docker-reference': 'ghcr.io/boxmunge/dashboard-starter'},
                                    'image': {'docker-manifest-digest': digest}, 'type': 'cosign container image signature'},
                       'optional': {}}]))
if tool == 'gh':
    mode = env['GH_MODE']
    if args[:2] == ['release', 'view']:
        if mode == 'absent':
            print('release not found', file=sys.stderr); sys.exit(1)
        if mode == 'reworded':
            print('Release not found for this tag', file=sys.stderr); sys.exit(1)
        if mode == 'error':
            print('HTTP 502: Bad Gateway', file=sys.stderr); sys.exit(1)
        print({'draft': 'true', 'published': 'false', 'odd': 'null'}[mode]); sys.exit(0)
    if args[0] == 'api':
        if mode == 'error':
            sys.exit(1)
        print('\\n'.join(env['GH_TAGS'].split())); sys.exit(0)
if tool == 'docker' and args[0] == 'login':
    assert sys.stdin.read().strip() == 'local-token'
    pathlib.Path(config).mkdir(parents=True, exist_ok=True)
    pathlib.Path(config, 'config.json').write_text('{"auths": {"ghcr.io": {}}}')
if tool == 'docker' and args[:2] == ['buildx', 'build']:
    pathlib.Path(args[args.index('--metadata-file') + 1]).write_text(
        json.dumps({'containerimage.digest': env['DIGEST']}))
if tool == 'cosign' and args[0] == 'verify' and args[-1].endswith(':' + env['VERSION']):
    # The tag an earlier run may have pushed.
    existing = env['EXISTING']
    if '--certificate-github-workflow-sha' in args:
        assert args[args.index('--certificate-github-workflow-sha') + 1] == env['GITHUB_SHA']
        if existing == 'this-commit':
            signed(env['EXISTING_DIGEST']); sys.exit(0)
        sys.exit(1)
    sys.exit(0 if existing == 'other-commit' else 1)
if env['FAIL'] and (args[0] == env['FAIL'] or ' '.join(args[:2]) == env['FAIL']):
    sys.exit(1)
if tool == 'cosign' and args[0] == 'verify':
    signed(args[-1].split('@')[1])
'''


def _run(tmp_path, step, version='0.13.0', *, fail='', existing='', gh='absent', tags='v0.13.0'):
    calls = tmp_path / 'calls.jsonl'
    calls.unlink(missing_ok=True)
    for tool in ('docker', 'cosign', 'gh'):
        path = tmp_path / tool
        path.write_text(_STUB)
        path.chmod(0o755)
    env = {**os.environ, 'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
           'GITHUB_REF_NAME': 'v' + version, 'GITHUB_ACTOR': 'boxmunge', 'RUNNER_TEMP': str(tmp_path),
           'GITHUB_REPOSITORY': 'boxmunge/boxmunge', 'GITHUB_SHA': SHA, 'CALLS': str(calls),
           'DIGEST': DIGEST, 'EXISTING_DIGEST': EXISTING_DIGEST, 'FAIL': fail, 'EXISTING': existing,
           'VERSION': version, 'TMPDIR': str(tmp_path), 'GH_MODE': gh, 'GH_TAGS': tags}
    for name in ('DOCKER_CONFIG', 'REGISTRY_TOKEN', 'GH_TOKEN'):
        env.pop(name, None)
    env.update({k: v.replace('${{ github.token }}', 'local-token') for k, v in step.get('env', {}).items()})
    proc = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', step['run']],
                          cwd=REPO, capture_output=True, text=True, timeout=30, env=env)
    actual = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return proc, [c[:-1] for c in actual], [c[-1] for c in actual]


def _assert_release_identity(verify, version, ref, *, sha=False):
    assert verify[:2] == ['cosign', 'verify'] and verify[-1] == ref
    assert verify[verify.index('--certificate-oidc-issuer') + 1] == 'https://token.actions.githubusercontent.com'
    assert verify[verify.index('--certificate-identity') + 1] == (
        f'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v{version}')
    assert verify[verify.index('--certificate-github-workflow-repository') + 1] == 'boxmunge/boxmunge'
    assert ('--certificate-github-workflow-sha' in verify) == sha
    if sha:
        assert verify[verify.index('--certificate-github-workflow-sha') + 1] == SHA


def test_privileges_order_and_one_run_per_tag():
    assert WORKFLOW['permissions'] == {'contents': 'read'}
    assert WORKFLOW['concurrency'] == {'group': 'release-${{ github.ref }}', 'cancel-in-progress': False}
    assert WORKFLOW['jobs']['build']['permissions'] == {'contents': 'read'}
    assert WORKFLOW['jobs']['publish']['permissions'] == {
        'contents': 'write', 'id-token': 'write', 'packages': 'write'}
    checkout = next(s for s in STEPS if s.get('uses', '').startswith('actions/checkout@'))
    # The commit the run started for: a moved tag cannot change what is signed.
    assert checkout['with']['ref'] == '${{ github.sha }}'
    draft = next(i for i, s in enumerate(STEPS) if s.get('with', {}).get('draft') is True)
    public = next(i for i, s in enumerate(STEPS) if '--draft=false' in s.get('run', ''))
    # The gate runs before anything else; nothing writes before it.
    assert STEPS.index(GATE) == 0
    assert draft < STEPS.index(SINGLE) < STEPS.index(STAGE) < STEPS.index(ANONYMOUS) < public
    for step in (GATE, SINGLE, STAGE, ANONYMOUS):
        assert not step.get('continue-on-error') and 'if' not in step


def test_no_credential_reaches_the_anonymous_check():
    assert 'env' not in ANONYMOUS
    for scope in (WORKFLOW, WORKFLOW['jobs']['publish']):
        assert 'env' not in scope or not any('token' in str(v) or 'secrets.' in str(v)
                                             for v in scope['env'].values())
    for credential in ('secrets.', 'github.token', 'REGISTRY_TOKEN', 'login', 'starter-docker'):
        assert credential not in ANONYMOUS['run']


def test_starter_image_names_its_source_repository():
    text = (REPO / 'plugins/dashboard-starter/Dockerfile').read_text()
    assert 'LABEL org.opencontainers.image.source="https://github.com/boxmunge/boxmunge"\n' in text


@pytest.mark.parametrize('gh,ok,message', [
    ('absent', True, 'No release of v0.13.0 yet'),
    ('draft', True, 'resuming it'),
    ('published', False, 'already published; a published release is not re-run'),
    ('error', False, 'could not read the release state'),
    # Only gh's exact wording counts as absent; anything else fails closed.
    ('reworded', False, 'could not read the release state'),
    ('odd', False, "unexpected release state 'null'")])
def test_a_published_release_is_never_re_run_and_errors_fail_closed(tmp_path, gh, ok, message):
    proc, actual, _ = _run(tmp_path, GATE, gh=gh)
    assert (proc.returncode == 0) == ok, proc.stderr
    assert message in proc.stdout
    assert [c[:3] for c in actual] == [['gh', 'release', 'view']]


@pytest.mark.parametrize('tags,ok', [('v0.13.0', True), ('v0.12.0 v0.13.0 v0.13.0-rc.1', True),
                                     ('v0.13.0 v0.13.0', False), ('v0.12.0', False)])
def test_exactly_one_release_has_the_tag(tmp_path, tags, ok):
    proc, _, _ = _run(tmp_path, SINGLE, gh='draft', tags=tags)
    assert (proc.returncode == 0) == ok, proc.stderr


def test_listing_releases_fails_closed(tmp_path):
    assert _run(tmp_path, SINGLE, gh='error')[0].returncode != 0


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('existing', ['', 'unsigned'])
@pytest.mark.parametrize('fail', ['', 'buildx build', 'sign', 'verify'])
def test_a_new_tag_is_built_pushed_and_signed_at_this_commit(tmp_path, version, existing, fail):
    proc, actual, _ = _run(tmp_path, STAGE, version, fail=fail, existing=existing)
    tag = f'{IMAGE}:{version}'
    # The tag is checked for this commit's signature, then for any of this release's, before any push.
    _assert_release_identity(actual[1], version, tag, sha=True)
    _assert_release_identity(actual[2], version, tag)
    assert actual[3] == ['docker', 'buildx', 'create', '--name', 'starter-publish',
                         '--driver', 'docker-container', '--use']
    build = actual[4]
    assert build[:3] == ['docker', 'buildx', 'build']
    assert build[build.index('--file') + 1] == 'plugins/dashboard-starter/Dockerfile'
    assert build[-1] == '.' and '--push' in build
    assert build[build.index('--tag') + 1] == tag
    digest_file = tmp_path / 'dashboard-starter.digest'
    if fail:
        assert proc.returncode != 0
        assert actual[-1][1:3] == fail.split() or actual[-1][1] == fail
        assert not digest_file.exists()
        return
    assert proc.returncode == 0, proc.stderr
    assert actual[-2] == ['cosign', 'sign', '--yes', f'{IMAGE}@{DIGEST}']
    _assert_release_identity(actual[-1], version, f'{IMAGE}@{DIGEST}', sha=True)
    assert digest_file.read_text() == DIGEST + '\n'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
def test_a_rerun_reuses_the_image_this_commit_already_signed(tmp_path, version):
    proc, actual, _ = _run(tmp_path, STAGE, version, existing='this-commit')
    assert proc.returncode == 0, proc.stderr
    assert f'Reusing {IMAGE}@{EXISTING_DIGEST}' in proc.stdout
    # Nothing is built, pushed or signed again.
    assert [c[:2] for c in actual] == [['docker', 'login'], ['cosign', 'verify']]
    _assert_release_identity(actual[1], version, f'{IMAGE}:{version}', sha=True)
    assert (tmp_path / 'dashboard-starter.digest').read_text() == EXISTING_DIGEST + '\n'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
def test_a_tag_signed_at_another_commit_is_refused(tmp_path, version):
    proc, actual, _ = _run(tmp_path, STAGE, version, existing='other-commit')
    assert proc.returncode != 0
    assert f'{IMAGE}:{version} is signed by this release\'s tag at another commit' in proc.stdout
    assert [c[:2] for c in actual] == [['docker', 'login'], ['cosign', 'verify'], ['cosign', 'verify']]
    assert not (tmp_path / 'dashboard-starter.digest').exists()


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('anonymous', [True, False])
def test_the_starter_must_pull_and_verify_without_credentials(tmp_path, version, anonymous):
    assert _run(tmp_path, STAGE, version)[0].returncode == 0
    # The publish step logged in; the check must not see that config or the token.
    assert (tmp_path / 'starter-docker' / 'config.json').exists()
    proc, actual, seen = _run(tmp_path, ANONYMOUS, version, fail='' if anonymous else 'verify')
    assert len(actual) == 1
    _assert_release_identity(actual[0], version, f'{IMAGE}@{DIGEST}')
    config = seen[0]['DOCKER_CONFIG']
    assert config and config != str(tmp_path / 'starter-docker') and seen[0]['config_files'] == []
    assert seen[0]['REGISTRY_TOKEN'] is None
    if anonymous:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode != 0
        assert 'does not pull and verify anonymously' in proc.stdout
        assert 'Make the package public' in proc.stdout and 'reuses' in proc.stdout
        assert 'delete' not in proc.stdout


def test_the_anonymous_check_refuses_without_a_recorded_digest(tmp_path):
    proc, actual, _ = _run(tmp_path, ANONYMOUS)
    assert proc.returncode != 0 and actual == []


def test_ci_builds_the_starter_like_the_release_without_credentials() -> None:
    ci = yaml.safe_load((REPO / '.github/workflows/ci.yml').read_text())
    job = ci['jobs']['starter-image']
    assert job['permissions'] == {'contents': 'read'} and 'if' not in job
    assert 'secrets' not in job and 'env' not in job
    checkout, build = job['steps']
    assert checkout['uses'].startswith('actions/checkout@')
    assert checkout['with'] == {'persist-credentials': False}
    assert 'env' not in build and 'secrets.' not in build['run']
    args = build['run'].split()
    assert args[:3] == ['docker', 'buildx', 'build']
    for forbidden in ('--push', 'login', '--output', '--load', '--tag'):
        assert forbidden not in args
    # The same Dockerfile and context as the release's publish step.
    release = ' '.join(STAGE['run'].replace('\\\n', ' ').split())
    assert 'docker buildx build --file plugins/dashboard-starter/Dockerfile ' in release
    assert release.split('--metadata-file')[1].split()[1] == '.'
    assert args[3:] == ['--file', 'plugins/dashboard-starter/Dockerfile', '.']
